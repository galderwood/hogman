//! Local PO Box persistence:
//! - Ephemeral `DoorHybridKem` keychain storage (`StoredDoorSecret`) + secret-free
//!   `pobox_doors.json` index for deterministic startup expiry sweeping (`L7`).
//! - Persisted 8-day anti-replay cache (`S1`, `L5`) with bounded per-sender and per-pen caps
//!   and monotonic `min_accepted_sent_at` eviction watermarks.
//! - Sealed-at-rest `SecretDrop` store (`S3`): stores strictly sealed `DirectEnvelope` CBOR
//!   (`0600`) with delete-on-consume and 7-day local TTL sweeping.
//! - Local `0600` inbox store for verified `TextMessage` direct mail & shouts (deduped by
//!   `(sender_pubkey, msg_id)`) plus separate raw `AgentResult` blob storage.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u16,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_bytes,
    expect_fixed_bytes, expect_i64, expect_text, expect_u16, zeroize_cbor_value,
};
use hogman_dag::pobox::{
    DoorSecret, MAX_AGENT_RESULT_BYTES, MAX_POBOX_ENVELOPE_BYTES, POBOX_CLOCK_SKEW_SECS,
    POBOX_ID_LEN,
};
use hogman_dag::{Ed25519PublicKey, GROUP_ID_LEN, GroupId};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CliError, Result};

use super::fs_security::{
    acquire_state_lock_exclusive, acquire_state_lock_shared, atomic_write_private,
    ensure_private_dir, read_private_file_bounded_readonly, wipe_and_remove_private_file,
};
use super::storage::{ClientStore, read_persisted_pens};
use super::types::{HotKeySlot, HotKeychainStore, KeySyncPolicy};

/// Retention window for persisted anti-replay records (8 days).
pub const POBOX_REPLAY_RETENTION_SECS: i64 = 8 * 86_400;

/// Per-sender cap for persisted anti-replay records.
pub const MAX_REPLAY_PER_SENDER: usize = 2_000;

/// Per-pen cap across all senders for persisted anti-replay records.
pub const MAX_REPLAY_PER_PEN: usize = 50_000;

const POBOX_DOORS_INDEX_FILE: &str = "pobox_doors.json";
const MAX_DOORS_INDEX_BYTES: usize = 1024 * 1024;
const MAX_REPLAY_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SEALED_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_INBOX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_AGENT_RESULTS_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_SENT_DMS_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of locally persisted text inbox entries retained per pen.
pub const MAX_INBOX_ENTRIES: usize = 5_000;

/// Maximum number of locally persisted `AgentResult` blobs retained per pen.
pub const MAX_AGENT_RESULTS: usize = 500;

/// Maximum cumulative disk size (16 MiB) of locally persisted `AgentResult` `.bin` blobs per pen.
pub const MAX_AGENT_RESULTS_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Local TTL (7 days) for persisted `AgentResult` blobs before sweeping.
pub const AGENT_RESULT_TTL_SECS: u64 = 7 * 86_400;

/// Current schema version for canonical CBOR [`AgentResultEnvelope`] payloads.
pub const AGENT_RESULT_ENVELOPE_VERSION: u16 = 1;

/// Maximum permitted JSON container nesting depth (`{...}` / `[...]`) in `AgentResult` payloads.
pub const MAX_AGENT_RESULT_JSON_DEPTH: usize = 32;

/// Maximum permitted length of `AgentResultEnvelope::app` (`^[a-z0-9][a-z0-9._/-]{0,63}$`).
pub const MAX_AGENT_RESULT_APP_LEN: usize = 64;

/// Maximum permitted length of `AgentResultEnvelope::content_type` (`<= 127` bytes).
pub const MAX_AGENT_RESULT_CONTENT_TYPE_LEN: usize = 127;

/// Maximum number of locally persisted sealed-at-rest `SecretDrop` blobs retained per pen.
pub const MAX_SEALED_SECRETS: usize = 1_000;

/// Maximum number of locally persisted sent DM echo entries retained per pen.
pub const MAX_SENT_DM_ENTRIES: usize = 500;

fn is_lower_hex_of_len(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_sender_pubkey_hex(sender_pubkey_hex: &str) -> Result<()> {
    if !is_lower_hex_of_len(sender_pubkey_hex, 64) {
        return Err(CliError::Config(
            "invalid sender_pubkey_hex: expected 64 lowercase hex chars".to_owned(),
        ));
    }
    Ok(())
}

fn decode_lower_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N]> {
    if !is_lower_hex_of_len(raw, N * 2) {
        return Err(CliError::Config(format!(
            "invalid {field}: expected {} lowercase hex chars",
            N * 2
        )));
    }
    let decoded =
        hex::decode(raw).map_err(|err| CliError::Config(format!("invalid {field} hex: {err}")))?;
    decoded
        .try_into()
        .map_err(|_| CliError::Config(format!("invalid {field} length: expected {N} bytes")))
}

fn pen_pobox_dir(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    root_dir.join("pobox").join(group_id.to_hex())
}

// ---------------------------------------------------------------------------
// 1. Ephemeral DoorHybridKem storage + secret-free pobox_doors.json index
// ---------------------------------------------------------------------------

/// Ephemeral opener state for one active PO Box public door, persisted inside
/// [`KeychainSlot::door_hybrid_kem`] (`ThisDeviceOnlyNonSynchronizable` / `0600`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StoredDoorSecret {
    #[zeroize(skip)]
    pub door_id: [u8; POBOX_ID_LEN],
    #[zeroize(skip)]
    pub group_id: GroupId,
    pub door_dk: Vec<u8>,
    pub door_secret: DoorSecret,
    #[zeroize(skip)]
    pub expires_at_unix: i64,
    #[zeroize(skip)]
    pub door_open_payload_cbor: Vec<u8>,
}

impl fmt::Debug for StoredDoorSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDoorSecret")
            .field("door_id", &hex::encode(self.door_id))
            .field("group_id", &self.group_id)
            .field("door_dk", &"<redacted>")
            .field("door_secret", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("door_open_payload_len", &self.door_open_payload_cbor.len())
            .finish()
    }
}

impl StoredDoorSecret {
    /// Encodes `self` into canonical integer-keyed CBOR inside a zeroizing buffer.
    pub fn to_canonical_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.expires_at_unix <= 0 {
            return Err(CliError::Config(
                "StoredDoorSecret expires_at_unix must be > 0".to_owned(),
            ));
        }
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_bytes(self.door_id.as_slice()))
            .insert(2, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(3, cbor_bytes(self.door_dk.as_slice()))
            .insert(4, cbor_bytes(self.door_secret.as_bytes().as_slice()))
            .insert(5, cbor_i64(self.expires_at_unix))
            .insert(6, cbor_bytes(self.door_open_payload_cbor.as_slice()));
        let encoded = encode_canonical_value_int_keys(&map.build())?;
        Ok(Zeroizing::new(encoded))
    }

    /// Decodes a [`StoredDoorSecret`] from canonical integer-keyed CBOR bytes, scrubbing the
    /// temporary decoded CBOR `Value` tree before returning.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let mut val = decode_canonical_value_int_keys(bytes)?;
        let res = (|| -> Result<Self> {
            let mut r = CborMapReader::new(&val)?;
            let door_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(1)?)?;
            let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(2)?)?);
            let door_dk = expect_bytes(r.take_required(3)?)?.to_vec();
            let door_secret =
                DoorSecret::from_bytes(expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(4)?)?);
            let expires_at_unix = expect_i64(r.take_required(5)?)?;
            let door_open_payload_cbor = expect_bytes(r.take_required(6)?)?.to_vec();
            r.finish()?;
            if expires_at_unix <= 0 {
                return Err(CliError::Config(
                    "StoredDoorSecret expires_at_unix must be > 0".to_owned(),
                ));
            }
            Ok(Self {
                door_id,
                group_id,
                door_dk,
                door_secret,
                expires_at_unix,
                door_open_payload_cbor,
            })
        })();
        zeroize_cbor_value(&mut val);
        res
    }
}

/// Secret-free index entry stored in `<state_dir>/pobox_doors.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoboxDoorIndexEntry {
    pub door_id_hex: String,
    pub group_id_hex: String,
    pub expires_at_unix: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoboxDoorsIndexFile {
    version: u16,
    doors: Vec<PoboxDoorIndexEntry>,
}

fn doors_index_path(root_dir: &Path) -> PathBuf {
    root_dir.join(POBOX_DOORS_INDEX_FILE)
}

fn read_doors_index_locked(root_dir: &Path) -> Result<Vec<PoboxDoorIndexEntry>> {
    let Some(bytes) =
        read_private_file_bounded_readonly(&doors_index_path(root_dir), MAX_DOORS_INDEX_BYTES)?
    else {
        return Ok(Vec::new());
    };
    let file: PoboxDoorsIndexFile = serde_json::from_slice(&bytes)
        .map_err(|err| CliError::Config(format!("corrupt {POBOX_DOORS_INDEX_FILE}: {err}")))?;
    Ok(file.doors)
}

fn write_doors_index_locked(root_dir: &Path, doors: &[PoboxDoorIndexEntry]) -> Result<()> {
    let file = PoboxDoorsIndexFile {
        version: 1,
        doors: doors.to_vec(),
    };
    let bytes = serde_json::to_vec_pretty(&file).map_err(|err| {
        CliError::Config(format!(
            "failed serializing {POBOX_DOORS_INDEX_FILE}: {err}"
        ))
    })?;
    atomic_write_private(&doors_index_path(root_dir), &bytes)
}

/// Stores `secret` in [`KeychainSlot::door_hybrid_kem`] and records only
/// `(door_id_hex, group_id_hex, expires_at_unix)` in `pobox_doors.json` (`0600`), performing both
/// mutations under ONE exclusive `.state.lock` while verifying `secret.group_id` still exists in
/// `client_state.json` when initialized so a concurrent `hogman leave` cannot race it.
pub fn save_door_secret(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    secret: &StoredDoorSecret,
) -> Result<()> {
    save_door_secret_inner(store, keychain, secret, false)
}

/// Same as [`save_door_secret`], unconditionally requiring `secret.group_id` to exist in
/// `client_state.json` under `.state.lock` (used by `open_pobox_door`).
pub(crate) fn save_door_secret_for_pen(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    secret: &StoredDoorSecret,
) -> Result<()> {
    save_door_secret_inner(store, keychain, secret, true)
}

fn save_door_secret_inner(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    secret: &StoredDoorSecret,
    require_state_file: bool,
) -> Result<()> {
    let encoded = secret.to_canonical_cbor()?;
    let slot = HotKeySlot::DoorHybridKem(secret.door_id);

    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let state_path = store.root_dir().join("client_state.json");
    let state_exists = match std::fs::symlink_metadata(&state_path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    if require_state_file || state_exists {
        let pens = read_persisted_pens(store.root_dir())?;
        if !pens.contains_key(&secret.group_id) {
            return Err(CliError::Config(format!(
                "pen {} not found in client_state.json; refusing to store door secret",
                secret.group_id.to_hex()
            )));
        }
    }

    keychain.store_hot_secret(
        &slot,
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &encoded,
    )?;

    let res = (|| -> Result<()> {
        let mut doors = read_doors_index_locked(store.root_dir())?;
        let door_id_hex = hex::encode(secret.door_id);
        doors.retain(|e| e.door_id_hex != door_id_hex);
        doors.push(PoboxDoorIndexEntry {
            door_id_hex,
            group_id_hex: secret.group_id.to_hex(),
            expires_at_unix: secret.expires_at_unix,
        });
        doors.sort_by(|a, b| {
            a.expires_at_unix
                .cmp(&b.expires_at_unix)
                .then_with(|| a.door_id_hex.cmp(&b.door_id_hex))
        });
        write_doors_index_locked(store.root_dir(), &doors)
    })();
    if let Err(err) = res {
        let _ = keychain.delete_hot_secret(&slot);
        return Err(err);
    }
    Ok(())
}

/// Loads a [`StoredDoorSecret`] from [`HotKeySlot::DoorHybridKem`].
pub fn load_door_secret(
    keychain: &dyn HotKeychainStore,
    door_id: &[u8; POBOX_ID_LEN],
) -> Result<Option<StoredDoorSecret>> {
    let Some(bytes) = keychain.load_hot_secret(&HotKeySlot::DoorHybridKem(*door_id))? else {
        return Ok(None);
    };
    let secret = StoredDoorSecret::from_canonical_cbor(&bytes)?;
    if secret.door_id != *door_id {
        return Err(CliError::Config(
            "stored door secret door_id does not match requested slot".to_owned(),
        ));
    }
    Ok(Some(secret))
}

/// Deletes a door's secret from [`HotKeySlot::DoorHybridKem`] and removes it from
/// `pobox_doors.json` atomically under ONE exclusive `.state.lock`.
pub fn delete_door_secret(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    door_id: &[u8; POBOX_ID_LEN],
) -> Result<()> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    keychain.delete_hot_secret(&HotKeySlot::DoorHybridKem(*door_id))?;
    let mut doors = read_doors_index_locked(store.root_dir())?;
    let door_id_hex = hex::encode(door_id);
    let before = doors.len();
    doors.retain(|e| e.door_id_hex != door_id_hex);
    if doors.len() != before {
        write_doors_index_locked(store.root_dir(), &doors)?;
    }
    Ok(())
}

/// Lists all secret-free entries recorded in `pobox_doors.json`.
pub fn list_door_index(store: &ClientStore) -> Result<Vec<PoboxDoorIndexEntry>> {
    let _lock = acquire_state_lock_shared(store.root_dir())?;
    read_doors_index_locked(store.root_dir())
}

/// Deterministically deletes all expired `DoorHybridKem` keychain slots indexed in
/// `pobox_doors.json` (`expires_at_unix <= now_unix`) and returns the number swept.
pub fn sweep_expired_door_keys(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    now_unix: i64,
) -> Result<usize> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let doors = read_doors_index_locked(store.root_dir())?;
    if doors.is_empty() {
        return Ok(0);
    }
    let mut kept = Vec::with_capacity(doors.len());
    let mut swept = 0usize;
    for entry in doors {
        if entry.expires_at_unix <= now_unix {
            if let Ok(door_id) =
                decode_lower_hex_fixed::<POBOX_ID_LEN>(&entry.door_id_hex, "door_id")
            {
                keychain.delete_hot_secret(&HotKeySlot::DoorHybridKem(door_id))?;
                swept += 1;
            }
        } else {
            kept.push(entry);
        }
    }
    if swept > 0 || kept.is_empty() {
        write_doors_index_locked(store.root_dir(), &kept)?;
    }
    Ok(swept)
}

/// Deletes every `HotKeySlot::DoorHybridKem(door_id)` matching `group_id_hex` without
/// re-acquiring `.state.lock` (caller MUST hold exclusive `.state.lock`, e.g. inside
/// `remove_pen_and_run_locked`). Attempts every matching slot even if one fails and rewrites
/// (or removes if empty) `pobox_doors.json`.
pub fn wipe_pen_pobox_doors_locked(
    root_dir: &Path,
    keychain: &dyn HotKeychainStore,
    group_id_hex: &str,
) -> Option<anyhow::Error> {
    let doors = match read_doors_index_locked(root_dir) {
        Ok(d) => d,
        Err(err) => return Some(err.into()),
    };
    if doors.is_empty() {
        return None;
    }
    let mut kept = Vec::with_capacity(doors.len());
    let mut first_err: Option<anyhow::Error> = None;
    let mut removed_any = false;
    for entry in doors {
        if entry.group_id_hex.eq_ignore_ascii_case(group_id_hex) {
            match decode_lower_hex_fixed::<POBOX_ID_LEN>(&entry.door_id_hex, "door_id") {
                Ok(door_id) => {
                    match keychain.delete_hot_secret(&HotKeySlot::DoorHybridKem(door_id)) {
                        Ok(()) => removed_any = true,
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err.into());
                            }
                            kept.push(entry);
                        }
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err.into());
                    }
                    kept.push(entry);
                }
            }
        } else {
            kept.push(entry);
        }
    }
    if removed_any {
        let write_res = if kept.is_empty() {
            wipe_and_remove_private_file(&doors_index_path(root_dir))
        } else {
            write_doors_index_locked(root_dir, &kept)
        };
        if let Err(err) = write_res
            && first_err.is_none()
        {
            first_err = Some(err.into());
        }
    }
    first_err
}

// ---------------------------------------------------------------------------
// 2. Persisted 8-day anti-replay cache (S1, L5)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedReplayCache {
    version: u16,
    entries: BTreeMap<String, BTreeMap<String, i64>>,
    #[serde(default)]
    min_accepted_sent_at: BTreeMap<String, i64>,
    #[serde(default)]
    max_now_seen_unix: i64,
}

/// Persisted per-pen anti-replay cache enforcing an 8-day retention window,
/// per-sender cap (`MAX_REPLAY_PER_SENDER`), per-pen cap (`MAX_REPLAY_PER_PEN`),
/// monotonic `min_accepted_sent_at` eviction watermarks, and fail-closed backward
/// clock-jump detection via `max_now_seen_unix`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PoboxReplayCache {
    entries: BTreeMap<[u8; 32], BTreeMap<[u8; POBOX_ID_LEN], i64>>,
    min_accepted_sent_at: BTreeMap<[u8; 32], i64>,
    max_now_seen_unix: i64,
}

pub(super) fn replay_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    pen_pobox_dir(root_dir, group_id).join("replay.json")
}

impl PoboxReplayCache {
    /// Creates an empty replay cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads the persisted replay cache for `group_id` (empty if not yet created).
    pub fn load(store: &ClientStore, group_id: &GroupId) -> Result<Self> {
        let _lock = acquire_state_lock_shared(store.root_dir())?;
        Self::load_from_path(&replay_path(store.root_dir(), group_id))
    }

    /// Atomically persists the replay cache for `group_id` (`0600`).
    pub fn save(&self, store: &ClientStore, group_id: &GroupId) -> Result<()> {
        let _lock = acquire_state_lock_exclusive(store.root_dir())?;
        self.save_to_path(&replay_path(store.root_dir(), group_id))
    }

    /// Executes a locked read-modify-write update against `<state_dir>/pobox/<gid>/replay.json`.
    pub fn with_locked<T, F>(store: &ClientStore, group_id: &GroupId, f: F) -> Result<T>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        let _lock = acquire_state_lock_exclusive(store.root_dir())?;
        let path = replay_path(store.root_dir(), group_id);
        let mut cache = Self::load_from_path(&path)?;
        let out = f(&mut cache)?;
        cache.save_to_path(&path)?;
        Ok(out)
    }

    /// Loads a replay cache directly from `path`.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let Some(bytes) = read_private_file_bounded_readonly(path, MAX_REPLAY_FILE_BYTES)? else {
            return Ok(Self::new());
        };
        let persisted: PersistedReplayCache = serde_json::from_slice(&bytes)
            .map_err(|err| CliError::Config(format!("corrupt PO Box replay cache: {err}")))?;
        let mut entries = BTreeMap::new();
        for (sender_hex, msgs) in persisted.entries {
            let sender_pk = decode_lower_hex_fixed::<32>(&sender_hex, "sender_pubkey")?;
            let mut decoded_msgs = BTreeMap::new();
            for (msg_hex, ts) in msgs {
                let msg_id = decode_lower_hex_fixed::<POBOX_ID_LEN>(&msg_hex, "msg_id")?;
                decoded_msgs.insert(msg_id, ts);
            }
            if !decoded_msgs.is_empty() {
                entries.insert(sender_pk, decoded_msgs);
            }
        }
        let mut min_accepted_sent_at = BTreeMap::new();
        for (sender_hex, floor) in persisted.min_accepted_sent_at {
            let sender_pk = decode_lower_hex_fixed::<32>(&sender_hex, "sender_pubkey")?;
            min_accepted_sent_at.insert(sender_pk, floor);
        }
        Ok(Self {
            entries,
            min_accepted_sent_at,
            max_now_seen_unix: persisted.max_now_seen_unix,
        })
    }

    /// Atomically persists the replay cache directly to `path` (`0600`).
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let mut entries = BTreeMap::new();
        for (sender_pk, msgs) in &self.entries {
            if msgs.is_empty() {
                continue;
            }
            let mut encoded_msgs = BTreeMap::new();
            for (msg_id, &ts) in msgs {
                encoded_msgs.insert(hex::encode(msg_id), ts);
            }
            entries.insert(hex::encode(sender_pk), encoded_msgs);
        }
        let mut min_accepted_sent_at = BTreeMap::new();
        for (sender_pk, &floor) in &self.min_accepted_sent_at {
            min_accepted_sent_at.insert(hex::encode(sender_pk), floor);
        }
        let persisted = PersistedReplayCache {
            version: 1,
            entries,
            min_accepted_sent_at,
            max_now_seen_unix: self.max_now_seen_unix,
        };
        let bytes = serde_json::to_vec(&persisted)
            .map_err(|err| CliError::Config(format!("failed serializing replay cache: {err}")))?;
        atomic_write_private(path, &bytes)
    }

    /// Total number of recorded `(sender_pk, msg_id)` entries currently retained.
    pub fn total_entries(&self) -> usize {
        self.entries.values().map(BTreeMap::len).sum()
    }

    /// Number of senders currently holding at least one retained entry.
    pub fn active_senders(&self) -> usize {
        self.entries.len()
    }

    /// Returns the high-water evicted `sent_at_unix` floor for `sender_pk`, if any.
    pub fn min_accepted_sent_at(&self, sender_pk: &[u8; 32]) -> Option<i64> {
        self.min_accepted_sent_at.get(sender_pk).copied()
    }

    /// Prunes entries and eviction floors older than `now_unix - POBOX_REPLAY_RETENTION_SECS`.
    ///
    /// Fails closed without pruning if `now_unix` jumped backward past `POBOX_CLOCK_SKEW_SECS`
    /// relative to `max_now_seen_unix`.
    pub fn prune(&mut self, now_unix: i64) -> Result<()> {
        if now_unix.saturating_add(POBOX_CLOCK_SKEW_SECS) < self.max_now_seen_unix {
            return Err(CliError::Config(format!(
                "PO Box replay cache detected backward clock jump (now={now_unix}, max_seen={}); refusing to prune. Fix the system clock first, then run 'hogman inbox --reset-clock-guard' to lower only the clock watermark while preserving all recorded replay entries and floors.",
                self.max_now_seen_unix
            )));
        }
        self.max_now_seen_unix = self.max_now_seen_unix.max(now_unix);
        let cutoff = now_unix.saturating_sub(POBOX_REPLAY_RETENTION_SECS);
        self.entries.retain(|_, msgs| {
            msgs.retain(|_, &mut ts| ts >= cutoff);
            !msgs.is_empty()
        });
        self.min_accepted_sent_at
            .retain(|_, &mut floor| floor >= cutoff);
        Ok(())
    }

    /// Checks and records `(sender_pk, msg_id, sent_at_unix)` against the 8-day anti-replay
    /// cache with caps `MAX_REPLAY_PER_SENDER` (`2_000`) and `MAX_REPLAY_PER_PEN` (`50_000`).
    ///
    /// Returns `Ok(true)` if newly accepted and recorded, `Ok(false)` on duplicate, stale, or
    /// `sent_at_unix <= min_accepted_sent_at[sender_pk]`, and `Err(_)` if active senders exceed
    /// `MAX_REPLAY_PER_PEN` (fail closed).
    pub fn check_and_record(
        &mut self,
        sender_pk: [u8; 32],
        msg_id: [u8; POBOX_ID_LEN],
        sent_at_unix: i64,
        now_unix: i64,
    ) -> Result<bool> {
        self.check_and_record_with_limits(
            sender_pk,
            msg_id,
            sent_at_unix,
            now_unix,
            MAX_REPLAY_PER_SENDER,
            MAX_REPLAY_PER_PEN,
        )
    }

    pub(crate) fn check_and_record_with_limits(
        &mut self,
        sender_pk: [u8; 32],
        msg_id: [u8; POBOX_ID_LEN],
        sent_at_unix: i64,
        now_unix: i64,
        max_per_sender: usize,
        max_per_pen: usize,
    ) -> Result<bool> {
        self.prune(now_unix)?;
        let cutoff = now_unix.saturating_sub(POBOX_REPLAY_RETENTION_SECS);
        if sent_at_unix < cutoff {
            return Ok(false);
        }
        if let Some(&floor) = self.min_accepted_sent_at.get(&sender_pk)
            && sent_at_unix <= floor
        {
            return Ok(false);
        }
        if self
            .entries
            .get(&sender_pk)
            .is_some_and(|msgs| msgs.contains_key(&msg_id))
        {
            return Ok(false);
        }

        let sender_present = self.entries.contains_key(&sender_pk);
        let active_senders = self.entries.len() + usize::from(!sender_present);
        if active_senders > max_per_pen {
            return Err(CliError::Config(format!(
                "PO Box replay cache exceeded maximum active senders ({max_per_pen}); failing closed"
            )));
        }

        let mut effective_cap = max_per_sender;
        if self.total_entries() >= max_per_pen {
            effective_cap = max_per_sender.min(max_per_pen / active_senders);
            let senders: Vec<[u8; 32]> = self.entries.keys().copied().collect();
            for s in senders {
                self.evict_sender_to(&s, effective_cap);
            }
            if let Some(&floor) = self.min_accepted_sent_at.get(&sender_pk)
                && sent_at_unix <= floor
            {
                return Ok(false);
            }
        }

        if let Some(msgs) = self.entries.get(&sender_pk)
            && msgs.len() >= effective_cap
        {
            let Some((min_ts, _min_id)) = min_entry(msgs) else {
                return Ok(false);
            };
            if sent_at_unix <= min_ts {
                return Ok(false);
            }
            self.evict_sender_to(&sender_pk, effective_cap - 1);
            if let Some(&floor) = self.min_accepted_sent_at.get(&sender_pk)
                && sent_at_unix <= floor
            {
                return Ok(false);
            }
        }

        self.entries
            .entry(sender_pk)
            .or_default()
            .insert(msg_id, sent_at_unix);
        Ok(true)
    }

    /// Ensures `(sender_pk, msg_id)` is tombstoned in the replay cache without triggering
    /// clock-jump pruning, closing the crash-between-index-and-replay resurrection window
    /// when deleting a local `AgentResult`. Returns `Ok(true)` if the cache was modified.
    pub(crate) fn ensure_tombstone(
        &mut self,
        sender_pk: [u8; 32],
        msg_id: [u8; POBOX_ID_LEN],
        sent_at_unix: i64,
    ) -> Result<bool> {
        self.ensure_tombstone_with_limits(
            sender_pk,
            msg_id,
            sent_at_unix,
            MAX_REPLAY_PER_SENDER,
            MAX_REPLAY_PER_PEN,
        )
    }

    pub(crate) fn ensure_tombstone_with_limits(
        &mut self,
        sender_pk: [u8; 32],
        msg_id: [u8; POBOX_ID_LEN],
        sent_at_unix: i64,
        max_per_sender: usize,
        max_per_pen: usize,
    ) -> Result<bool> {
        if self
            .entries
            .get(&sender_pk)
            .is_some_and(|msgs| msgs.contains_key(&msg_id))
        {
            return Ok(false);
        }
        if let Some(&floor) = self.min_accepted_sent_at.get(&sender_pk)
            && sent_at_unix <= floor
        {
            return Ok(false);
        }

        let sender_present = self.entries.contains_key(&sender_pk);
        let active_senders = self.entries.len() + usize::from(!sender_present);
        if active_senders > max_per_pen {
            return Err(CliError::Config(format!(
                "PO Box replay cache exceeded maximum active senders ({max_per_pen}); failing closed"
            )));
        }

        let mut effective_cap = max_per_sender;
        if self.total_entries() >= max_per_pen {
            effective_cap = max_per_sender.min(max_per_pen / active_senders);
            let senders: Vec<[u8; 32]> = self.entries.keys().copied().collect();
            for s in senders {
                self.evict_sender_to(&s, effective_cap);
            }
            if let Some(&floor) = self.min_accepted_sent_at.get(&sender_pk)
                && sent_at_unix <= floor
            {
                return Ok(true);
            }
        }

        if let Some(msgs) = self.entries.get(&sender_pk)
            && msgs.len() >= effective_cap
            && let Some((min_ts, _)) = min_entry(msgs)
        {
            if sent_at_unix <= min_ts {
                let floor = self
                    .min_accepted_sent_at
                    .entry(sender_pk)
                    .or_insert(sent_at_unix);
                if sent_at_unix > *floor {
                    *floor = sent_at_unix;
                }
                return Ok(true);
            }
            self.evict_sender_to(&sender_pk, effective_cap.saturating_sub(1));
        }

        self.entries
            .entry(sender_pk)
            .or_default()
            .insert(msg_id, sent_at_unix);
        Ok(true)
    }

    fn evict_sender_to(&mut self, sender_pk: &[u8; 32], target_len: usize) {
        let Some(msgs) = self.entries.get_mut(sender_pk) else {
            return;
        };
        while msgs.len() > target_len {
            let Some((min_ts, min_id)) = min_entry(msgs) else {
                break;
            };
            msgs.remove(&min_id);
            let entry = self
                .min_accepted_sent_at
                .entry(*sender_pk)
                .or_insert(min_ts);
            if min_ts > *entry {
                *entry = min_ts;
            }
        }
        if msgs.is_empty() {
            self.entries.remove(sender_pk);
        }
    }
}

fn min_entry(msgs: &BTreeMap<[u8; POBOX_ID_LEN], i64>) -> Option<(i64, [u8; POBOX_ID_LEN])> {
    msgs.iter().map(|(&id, &ts)| (ts, id)).min()
}

/// Lowers only `max_now_seen_unix` in `<state_dir>/pobox/<gid>/replay.json` to `now_unix`
/// (never raising it) while preserving all recorded replay entries and `min_accepted_sent_at`
/// floors. Returns `(previous_max_now_seen_unix, new_max_now_seen_unix)`.
pub fn reset_clock_watermark(
    store: &ClientStore,
    group_id: &GroupId,
    now_unix: i64,
) -> Result<(i64, i64)> {
    PoboxReplayCache::with_locked(store, group_id, |cache| {
        let old = cache.max_now_seen_unix;
        let new = old.min(now_unix);
        cache.max_now_seen_unix = new;
        Ok((old, new))
    })
}

// ---------------------------------------------------------------------------
// 3. Sealed-at-rest SecretDrop store (S3)
// ---------------------------------------------------------------------------

/// Metadata entry for one sealed-at-rest `SecretDrop` envelope (NO plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSecretIndexEntry {
    pub sender_pubkey_hex: String,
    pub msg_id_hex: String,
    pub expires_at_unix: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedSecretsIndexFile {
    version: u16,
    items: Vec<SealedSecretIndexEntry>,
}

fn sealed_secrets_dir(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    pen_pobox_dir(root_dir, group_id).join("sealed_secrets")
}

fn sealed_secrets_index_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    sealed_secrets_dir(root_dir, group_id).join("index.json")
}

fn sealed_secret_file_path(
    root_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<PathBuf> {
    validate_sender_pubkey_hex(sender_pubkey_hex)?;
    Ok(sealed_secrets_dir(root_dir, group_id)
        .join(format!("{sender_pubkey_hex}_{}.cbor", hex::encode(msg_id))))
}

fn read_sealed_index_locked(
    root_dir: &Path,
    group_id: &GroupId,
) -> Result<Vec<SealedSecretIndexEntry>> {
    let Some(bytes) = read_private_file_bounded_readonly(
        &sealed_secrets_index_path(root_dir, group_id),
        MAX_SEALED_INDEX_BYTES,
    )?
    else {
        return Ok(Vec::new());
    };
    let parsed: SealedSecretsIndexFile = serde_json::from_slice(&bytes)
        .map_err(|err| CliError::Config(format!("corrupt sealed secrets index: {err}")))?;
    Ok(parsed.items)
}

#[derive(Serialize)]
struct BorrowedSealedSecretsIndex<'a> {
    version: u16,
    items: &'a [SealedSecretIndexEntry],
}

fn serialize_sealed_index_bounded(
    items: &mut Vec<SealedSecretIndexEntry>,
    keep_key: Option<(&str, &str)>,
    max_entries: usize,
    max_bytes: usize,
) -> Result<(Vec<u8>, Vec<SealedSecretIndexEntry>)> {
    let mut kept_special: Option<SealedSecretIndexEntry> = None;
    if let Some((keep_sender, keep_msg_id)) = keep_key
        && let Some(pos) = items
            .iter()
            .position(|e| e.sender_pubkey_hex == keep_sender && e.msg_id_hex == keep_msg_id)
    {
        kept_special = Some(items.remove(pos));
    }

    items.sort_by(|a, b| {
        a.expires_at_unix
            .cmp(&b.expires_at_unix)
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });

    let mut evicted = Vec::new();
    let max_others = if kept_special.is_some() {
        max_entries.saturating_sub(1)
    } else {
        max_entries
    };
    if items.len() > max_others {
        let excess = items.len() - max_others;
        evicted.extend(items.drain(0..excess));
    }

    // Place any newly added entry at the back so dropping oldest `other` entries from the front
    // preserves the newest entry unless even it alone exceeds `max_bytes`.
    if let Some(special) = kept_special {
        items.push(special);
    }

    let serialize_slice = |slice: &[SealedSecretIndexEntry]| -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(&BorrowedSealedSecretsIndex {
            version: 1,
            items: slice,
        })
        .map_err(|err| CliError::Config(format!("failed serializing sealed secrets index: {err}")))
    };

    let bytes = serialize_slice(items)?;
    if bytes.len() > max_bytes {
        let mut lo = 1usize;
        let mut hi = items.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let probe = serialize_slice(&items[mid..])?;
            if probe.len() <= max_bytes {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        evicted.extend(items.drain(0..lo));
    }

    items.sort_by(|a, b| {
        a.expires_at_unix
            .cmp(&b.expires_at_unix)
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });
    let final_bytes = serialize_slice(items)?;
    if final_bytes.len() > max_bytes {
        return Err(CliError::Config(format!(
            "sealed secrets index ({} bytes) exceeds maximum {max_bytes}-byte limit",
            final_bytes.len()
        )));
    }
    Ok((final_bytes, evicted))
}

fn write_sealed_index_locked(
    root_dir: &Path,
    group_id: &GroupId,
    items: &[SealedSecretIndexEntry],
) -> Result<()> {
    let mut bounded = items.to_vec();
    let (bytes, _evicted) = serialize_sealed_index_bounded(
        &mut bounded,
        None,
        MAX_SEALED_SECRETS,
        MAX_SEALED_INDEX_BYTES,
    )?;
    atomic_write_private(&sealed_secrets_index_path(root_dir, group_id), &bytes)
}

fn wipe_evicted_sealed_blobs(
    root_dir: &Path,
    group_id: &GroupId,
    evicted: &[SealedSecretIndexEntry],
) {
    for ev in evicted {
        if let Ok(msg_id) = decode_lower_hex_fixed::<POBOX_ID_LEN>(&ev.msg_id_hex, "msg_id")
            && let Ok(path) =
                sealed_secret_file_path(root_dir, group_id, &ev.sender_pubkey_hex, &msg_id)
        {
            let _ = wipe_and_remove_private_file(&path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn store_sealed_secret_locked_with_limits(
    root_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
    envelope_cbor: &[u8],
    expires_at_unix: i64,
    max_entries: usize,
    max_bytes: usize,
) -> Result<()> {
    validate_sender_pubkey_hex(sender_pubkey_hex)?;
    if envelope_cbor.is_empty() || envelope_cbor.len() > MAX_POBOX_ENVELOPE_BYTES {
        return Err(CliError::Config(format!(
            "sealed secret envelope length {} out of bounds (1..={MAX_POBOX_ENVELOPE_BYTES})",
            envelope_cbor.len()
        )));
    }
    if expires_at_unix <= 0 {
        return Err(CliError::Config(
            "sealed secret expires_at_unix must be > 0".to_owned(),
        ));
    }
    let path = sealed_secret_file_path(root_dir, group_id, sender_pubkey_hex, msg_id)?;
    ensure_private_dir(&sealed_secrets_dir(root_dir, group_id))?;
    atomic_write_private(&path, envelope_cbor)?;

    let mut items = read_sealed_index_locked(root_dir, group_id)?;
    let msg_id_hex = hex::encode(msg_id);
    items.retain(|e| !(e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex));
    items.push(SealedSecretIndexEntry {
        sender_pubkey_hex: sender_pubkey_hex.to_owned(),
        msg_id_hex: msg_id_hex.clone(),
        expires_at_unix,
    });
    let (bytes, evicted) = serialize_sealed_index_bounded(
        &mut items,
        Some((sender_pubkey_hex, &msg_id_hex)),
        max_entries,
        max_bytes,
    )?;
    if !items
        .iter()
        .any(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
    {
        let _ = wipe_and_remove_private_file(&path);
        return Err(CliError::Config(format!(
            "sealed secrets index cannot fit entry within {max_bytes}-byte cap"
        )));
    }
    atomic_write_private(&sealed_secrets_index_path(root_dir, group_id), &bytes)?;
    wipe_evicted_sealed_blobs(root_dir, group_id, &evicted);
    Ok(())
}

/// Persists an accepted `SecretDrop` strictly as sealed `DirectEnvelope` canonical CBOR (`0600`)
/// under a sender-scoped filename `<sender_pubkey_hex>_<msg_id_hex>.cbor` with a local TTL expiry
/// (NO plaintext is ever written to disk), evicting soonest-expiring entries and zero-wiping their
/// blobs before writing so `index.json` never exceeds `MAX_SEALED_INDEX_BYTES`.
pub fn store_sealed_secret(
    store: &ClientStore,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
    envelope_cbor: &[u8],
    expires_at_unix: i64,
) -> Result<()> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    store_sealed_secret_locked_with_limits(
        store.root_dir(),
        group_id,
        sender_pubkey_hex,
        msg_id,
        envelope_cbor,
        expires_at_unix,
        MAX_SEALED_SECRETS,
        MAX_SEALED_INDEX_BYTES,
    )
}

/// Under ONE exclusive `.state.lock`, reloads authoritative `replay.json`, checks
/// `check_and_record` BEFORE persisting (skipping persistence when already recorded so a
/// zero-wiped `SecretDrop` can NEVER be resurrected), and persists the sealed CBOR + index
/// strictly BEFORE atomically writing `replay.json`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_and_store_sealed_secret_atomic(
    store: &ClientStore,
    group_id: &GroupId,
    sender_pk: [u8; 32],
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
    sent_at_unix: i64,
    now_unix: i64,
    envelope_cbor: &[u8],
    expires_at_unix: i64,
) -> Result<bool> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let rp_path = replay_path(store.root_dir(), group_id);
    let mut cache = PoboxReplayCache::load_from_path(&rp_path)?;
    if !cache.check_and_record(sender_pk, *msg_id, sent_at_unix, now_unix)? {
        return Ok(false);
    }
    store_sealed_secret_locked_with_limits(
        store.root_dir(),
        group_id,
        sender_pubkey_hex,
        msg_id,
        envelope_cbor,
        expires_at_unix,
        MAX_SEALED_SECRETS,
        MAX_SEALED_INDEX_BYTES,
    )?;
    cache.save_to_path(&rp_path)?;
    Ok(true)
}

/// Lists all pending sealed-at-rest `SecretDrop` index entries for `group_id` rooted at `state_dir`.
pub fn list_sealed_secrets_in_dir(
    state_dir: &Path,
    group_id: &GroupId,
) -> Result<Vec<SealedSecretIndexEntry>> {
    let _lock = acquire_state_lock_shared(state_dir)?;
    read_sealed_index_locked(state_dir, group_id)
}

/// Lists all pending sealed-at-rest `SecretDrop` index entries for `group_id`.
pub fn list_sealed_secrets(
    store: &ClientStore,
    group_id: &GroupId,
) -> Result<Vec<SealedSecretIndexEntry>> {
    list_sealed_secrets_in_dir(store.root_dir(), group_id)
}

/// Returns the on-disk byte size of a sealed `SecretDrop` envelope using strictly `symlink_metadata`
/// (`lstat`) — NEVER opens or reads ciphertext or plaintext.
pub fn sealed_secret_size_bytes_metadata_only(
    state_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id_hex: &str,
) -> Option<u64> {
    if !is_lower_hex_of_len(sender_pubkey_hex, 64)
        || !is_lower_hex_of_len(msg_id_hex, POBOX_ID_LEN * 2)
    {
        return None;
    }
    let path = sealed_secrets_dir(state_dir, group_id)
        .join(format!("{sender_pubkey_hex}_{msg_id_hex}.cbor"));
    let meta = std::fs::symlink_metadata(&path).ok()?;
    meta.file_type().is_file().then_some(meta.len())
}

/// Reads a sealed `SecretDrop` CBOR file without deleting it.
///
/// Fails closed if multiple distinct senders share the same `msg_id`, printing their sender
/// prefixes so the caller can disambiguate.
pub fn read_sealed_secret(
    store: &ClientStore,
    group_id: &GroupId,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<Option<(SealedSecretIndexEntry, Zeroizing<Vec<u8>>)>> {
    let _lock = acquire_state_lock_shared(store.root_dir())?;
    let items = read_sealed_index_locked(store.root_dir(), group_id)?;
    let msg_id_hex = hex::encode(msg_id);
    let matches: Vec<SealedSecretIndexEntry> = items
        .into_iter()
        .filter(|e| e.msg_id_hex == msg_id_hex)
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [entry] => {
            let path = sealed_secret_file_path(
                store.root_dir(),
                group_id,
                &entry.sender_pubkey_hex,
                msg_id,
            )?;
            let Some(data) = read_private_file_bounded_readonly(&path, MAX_POBOX_ENVELOPE_BYTES)?
            else {
                return Ok(None);
            };
            Ok(Some((entry.clone(), data)))
        }
        many => {
            let prefixes: Vec<String> = many
                .iter()
                .map(|e| e.sender_pubkey_hex.chars().take(12).collect())
                .collect();
            Err(CliError::Config(format!(
                "ambiguous sealed secret msg_id {msg_id_hex}: matches {} senders ({})",
                many.len(),
                prefixes.join(", ")
            )))
        }
    }
}

/// Zero-wipes and deletes a sender-scoped sealed `SecretDrop` CBOR file and removes the matching
/// `(sender_pubkey_hex, msg_id_hex)` entry from `index.json`.
pub fn delete_sealed_secret(
    store: &ClientStore,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<bool> {
    let path = sealed_secret_file_path(store.root_dir(), group_id, sender_pubkey_hex, msg_id)?;
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let file_existed = match path.symlink_metadata() {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    if file_existed {
        wipe_and_remove_private_file(&path)?;
    }
    let mut items = read_sealed_index_locked(store.root_dir(), group_id)?;
    let msg_id_hex = hex::encode(msg_id);
    let before = items.len();
    items.retain(|e| !(e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex));
    let index_removed = items.len() != before;
    if index_removed {
        write_sealed_index_locked(store.root_dir(), group_id, &items)?;
    }
    Ok(file_existed || index_removed)
}

/// Zero-wipes and deletes all sealed `SecretDrop` envelopes with `expires_at_unix <= now_unix`.
pub fn sweep_expired_sealed_secrets(
    store: &ClientStore,
    group_id: &GroupId,
    now_unix: i64,
) -> Result<usize> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let items = read_sealed_index_locked(store.root_dir(), group_id)?;
    if items.is_empty() {
        return Ok(0);
    }
    let mut kept = Vec::with_capacity(items.len());
    let mut swept = 0usize;
    for entry in items {
        if entry.expires_at_unix <= now_unix {
            let msg_id = decode_lower_hex_fixed::<POBOX_ID_LEN>(&entry.msg_id_hex, "msg_id")?;
            let path = sealed_secret_file_path(
                store.root_dir(),
                group_id,
                &entry.sender_pubkey_hex,
                &msg_id,
            )?;
            wipe_and_remove_private_file(&path)?;
            swept += 1;
        } else {
            kept.push(entry);
        }
    }
    if swept > 0 || kept.is_empty() {
        write_sealed_index_locked(store.root_dir(), group_id, &kept)?;
    }
    Ok(swept)
}

// ---------------------------------------------------------------------------
// 4. Local inbox store (TextMessage direct/shouts + separate AgentResult bytes)
// ---------------------------------------------------------------------------

/// Message class stored in the local `0600` PO Box text inbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxKind {
    DirectText,
    Shout,
    PinnedShout,
}

/// One received `TextMessage` (direct mail or `#pen` shout) persisted locally BEFORE `/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxEntry {
    pub kind: InboxKind,
    pub sender_pubkey_hex: String,
    pub msg_id_hex: String,
    pub sent_at_unix: i64,
    pub received_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shout_seq: Option<u64>,
    pub body_text: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedInboxFile {
    version: u16,
    #[serde(default)]
    shout_cursor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_direct_poll_unix: Option<i64>,
    entries: Vec<InboxEntry>,
}

fn inbox_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    pen_pobox_dir(root_dir, group_id).join("inbox.json")
}

fn read_inbox_locked(root_dir: &Path, group_id: &GroupId) -> Result<PersistedInboxFile> {
    let Some(bytes) =
        read_private_file_bounded_readonly(&inbox_path(root_dir, group_id), MAX_INBOX_FILE_BYTES)?
    else {
        return Ok(PersistedInboxFile {
            version: 1,
            shout_cursor: 0,
            last_direct_poll_unix: None,
            entries: Vec::new(),
        });
    };
    serde_json::from_slice(&bytes)
        .map_err(|err| CliError::Config(format!("corrupt PO Box inbox: {err}")))
}

#[derive(Serialize)]
struct BorrowedInboxFile<'a> {
    version: u16,
    shout_cursor: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_direct_poll_unix: Option<i64>,
    entries: &'a [InboxEntry],
}

fn serialize_inbox_bounded(
    inbox: &mut PersistedInboxFile,
    max_entries: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if inbox.entries.len() > max_entries {
        let excess = inbox.entries.len() - max_entries;
        inbox.entries.drain(0..excess);
    }
    let serialize_slice = |slice: &[InboxEntry]| -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(&BorrowedInboxFile {
            version: inbox.version,
            shout_cursor: inbox.shout_cursor,
            last_direct_poll_unix: inbox.last_direct_poll_unix,
            entries: slice,
        })
        .map_err(|err| CliError::Config(format!("failed serializing PO Box inbox: {err}")))
    };

    let bytes = serialize_slice(&inbox.entries)?;
    if bytes.len() <= max_bytes {
        return Ok(bytes);
    }

    let mut lo = 1usize;
    let mut hi = inbox.entries.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let probe = serialize_slice(&inbox.entries[mid..])?;
        if probe.len() <= max_bytes {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    inbox.entries.drain(0..lo);
    let final_bytes = serialize_slice(&inbox.entries)?;
    if final_bytes.len() > max_bytes {
        return Err(CliError::Config(format!(
            "PO Box inbox ({} bytes) exceeds maximum {max_bytes}-byte limit",
            final_bytes.len()
        )));
    }
    Ok(final_bytes)
}

fn write_inbox_locked_with_limits(
    root_dir: &Path,
    group_id: &GroupId,
    inbox: &mut PersistedInboxFile,
    max_entries: usize,
    max_bytes: usize,
) -> Result<()> {
    let bytes = serialize_inbox_bounded(inbox, max_entries, max_bytes)?;
    atomic_write_private(&inbox_path(root_dir, group_id), &bytes)
}

fn write_inbox_locked(
    root_dir: &Path,
    group_id: &GroupId,
    inbox: &mut PersistedInboxFile,
) -> Result<()> {
    write_inbox_locked_with_limits(
        root_dir,
        group_id,
        inbox,
        MAX_INBOX_ENTRIES,
        MAX_INBOX_FILE_BYTES,
    )
}

fn append_inbox_entries_locked_with_limits(
    root_dir: &Path,
    group_id: &GroupId,
    new_entries: &[InboxEntry],
    advance_shout_cursor_to: Option<u64>,
    max_entries: usize,
    max_bytes: usize,
) -> Result<(usize, u64)> {
    let mut inbox = read_inbox_locked(root_dir, group_id)?;
    let mut seen: BTreeSet<(String, String)> = inbox
        .entries
        .iter()
        .map(|e| (e.sender_pubkey_hex.clone(), e.msg_id_hex.clone()))
        .collect();
    let mut inserted = 0usize;
    for entry in new_entries {
        if !is_lower_hex_of_len(&entry.sender_pubkey_hex, 64) {
            return Err(CliError::Config(
                "inbox entry sender_pubkey_hex must be 64 lowercase hex chars".to_owned(),
            ));
        }
        if !is_lower_hex_of_len(&entry.msg_id_hex, POBOX_ID_LEN * 2) {
            return Err(CliError::Config(
                "inbox entry msg_id_hex must be 32 lowercase hex chars".to_owned(),
            ));
        }
        let key = (entry.sender_pubkey_hex.clone(), entry.msg_id_hex.clone());
        if seen.insert(key) {
            inbox.entries.push(entry.clone());
            inserted += 1;
        }
    }
    let mut cursor_changed = false;
    if let Some(new_after_seq) = advance_shout_cursor_to
        && new_after_seq > inbox.shout_cursor
    {
        inbox.shout_cursor = new_after_seq;
        cursor_changed = true;
    }
    if inserted > 0 || cursor_changed {
        inbox.version = 1;
        write_inbox_locked_with_limits(root_dir, group_id, &mut inbox, max_entries, max_bytes)?;
    }
    Ok((inserted, inbox.shout_cursor))
}

/// Verified text message (direct or shout) queued for batched single-lock replay check and
/// inbox persistence.
pub(crate) struct PendingInboxMessage {
    pub sender_pk: [u8; 32],
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sent_at_unix: i64,
    pub entry: InboxEntry,
}

/// Summary returned by [`record_and_append_inbox_batch_atomic`].
pub(crate) struct InboxBatchCommitOutcome {
    pub accepted_count: usize,
    pub duplicate_count: usize,
    pub shout_cursor: u64,
    /// Metadata of newly committed entries: `(sender_pubkey_hex, msg_id_hex, received_at_unix)`.
    pub accepted_entries: Vec<(String, String, i64)>,
}

/// Under ONE exclusive `.state.lock`, reloads authoritative `replay.json` ONCE (zero cloning),
/// runs `check_and_record` in-place for every message in `messages`, writes all newly accepted
/// `InboxEntry` items (and optional monotonic `shout_cursor`) to `inbox.json` in ONE bounded
/// atomic write strictly BEFORE atomically writing `replay.json` ONCE.
pub(crate) fn record_and_append_inbox_batch_atomic(
    store: &ClientStore,
    group_id: &GroupId,
    messages: &[PendingInboxMessage],
    now_unix: i64,
    advance_shout_cursor_to: Option<u64>,
) -> Result<InboxBatchCommitOutcome> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let rp_path = replay_path(store.root_dir(), group_id);

    let mut accepted_entries = Vec::with_capacity(messages.len());
    let mut duplicate_count = 0usize;
    let mut cache_opt = None;

    if !messages.is_empty() {
        let mut cache = PoboxReplayCache::load_from_path(&rp_path)?;
        for msg in messages {
            if cache.check_and_record(msg.sender_pk, msg.msg_id, msg.sent_at_unix, now_unix)? {
                accepted_entries.push(msg.entry.clone());
            } else {
                duplicate_count += 1;
            }
        }
        cache_opt = Some(cache);
    }

    let accepted_count = accepted_entries.len();
    let (_, shout_cursor) = append_inbox_entries_locked_with_limits(
        store.root_dir(),
        group_id,
        &accepted_entries,
        advance_shout_cursor_to,
        MAX_INBOX_ENTRIES,
        MAX_INBOX_FILE_BYTES,
    )?;

    if accepted_count > 0
        && let Some(cache) = cache_opt
    {
        cache.save_to_path(&rp_path)?;
    }

    let committed_meta = accepted_entries
        .into_iter()
        .map(|e| (e.sender_pubkey_hex, e.msg_id_hex, e.received_at_unix))
        .collect();

    Ok(InboxBatchCommitOutcome {
        accepted_count,
        duplicate_count,
        shout_cursor,
        accepted_entries: committed_meta,
    })
}

/// Appends text inbox entries deduplicated strictly by `(sender_pubkey_hex, msg_id_hex)`,
/// evicting oldest entries before writing so `inbox.json` never exceeds `MAX_INBOX_FILE_BYTES`.
/// Returns the number of newly inserted entries.
pub fn append_inbox_entries(
    store: &ClientStore,
    group_id: &GroupId,
    new_entries: &[InboxEntry],
) -> Result<usize> {
    if new_entries.is_empty() {
        return Ok(0);
    }
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let (inserted, _) = append_inbox_entries_locked_with_limits(
        store.root_dir(),
        group_id,
        new_entries,
        None,
        MAX_INBOX_ENTRIES,
        MAX_INBOX_FILE_BYTES,
    )?;
    Ok(inserted)
}

/// Lists all locally persisted text inbox entries for `group_id` rooted at `state_dir`.
pub fn list_inbox_entries_in_dir(state_dir: &Path, group_id: &GroupId) -> Result<Vec<InboxEntry>> {
    let _lock = acquire_state_lock_shared(state_dir)?;
    Ok(read_inbox_locked(state_dir, group_id)?.entries)
}

/// Lists all locally persisted text inbox entries for `group_id`.
pub fn list_inbox_entries(store: &ClientStore, group_id: &GroupId) -> Result<Vec<InboxEntry>> {
    list_inbox_entries_in_dir(store.root_dir(), group_id)
}

/// Reads the persisted monotonic `#pen` shout `after_seq` cursor for `group_id`.
pub fn get_shout_cursor(store: &ClientStore, group_id: &GroupId) -> Result<u64> {
    let _lock = acquire_state_lock_shared(store.root_dir())?;
    Ok(read_inbox_locked(store.root_dir(), group_id)?.shout_cursor)
}

/// Monotonically advances the persisted `#pen` shout `after_seq` cursor for `group_id`.
pub fn advance_shout_cursor(
    store: &ClientStore,
    group_id: &GroupId,
    new_after_seq: u64,
) -> Result<u64> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let mut inbox = read_inbox_locked(store.root_dir(), group_id)?;
    if new_after_seq > inbox.shout_cursor {
        inbox.version = 1;
        inbox.shout_cursor = new_after_seq;
        write_inbox_locked(store.root_dir(), group_id, &mut inbox)?;
    }
    Ok(inbox.shout_cursor)
}

/// Reads the persisted last successful direct PO Box inbox poll timestamp (Unix seconds) for
/// `group_id` under a shared `.state.lock` (strictly read-only; returns `Ok(None)` when
/// `inbox.json` does not exist or has never recorded a direct poll).
pub fn get_last_direct_poll_unix_readonly(
    state_dir: &Path,
    group_id: &GroupId,
) -> Result<Option<i64>> {
    let _lock = acquire_state_lock_shared(state_dir)?;
    Ok(read_inbox_locked(state_dir, group_id)?.last_direct_poll_unix)
}

/// Atomically persists the monotonic last successful direct PO Box inbox poll timestamp
/// (`last_direct_poll_unix`) on `<state_dir>/pens/<group_id>/pobox/inbox.json` under an
/// exclusive `.state.lock` (including 0-envelope syncs).
pub fn record_last_direct_poll_unix_atomic(
    state_dir: &Path,
    group_id: &GroupId,
    now_unix: i64,
) -> Result<i64> {
    let _lock = acquire_state_lock_exclusive(state_dir)?;
    let mut inbox = read_inbox_locked(state_dir, group_id)?;
    let next = inbox
        .last_direct_poll_unix
        .map_or(now_unix, |prev| prev.max(now_unix));
    if inbox.last_direct_poll_unix != Some(next) || !inbox_path(state_dir, group_id).exists() {
        inbox.version = 1;
        inbox.last_direct_poll_unix = Some(next);
        write_inbox_locked(state_dir, group_id, &mut inbox)?;
    }
    Ok(next)
}

// ---------------------------------------------------------------------------
// 4b. AgentResult canonical CBOR envelope codec, iterative JSON depth check,
//     fault-isolated projection, indexed TTL/byte-cap storage, & delete
// ---------------------------------------------------------------------------

/// Validates an `AgentResult` application namespace against `^[a-z0-9][a-z0-9._/-]{0,63}$`.
pub fn validate_agent_result_app(app: &str) -> Result<()> {
    let bytes = app.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_AGENT_RESULT_APP_LEN {
        return Err(CliError::Config(format!(
            "invalid AgentResult app namespace: length {} out of bounds (1..={MAX_AGENT_RESULT_APP_LEN})",
            bytes.len()
        )));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(CliError::Config(
            "invalid AgentResult app namespace: must start with [a-z0-9]".to_owned(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'/' | b'-'))
    {
        return Err(CliError::Config(
            "invalid AgentResult app namespace: allowed characters are [a-z0-9._/-]".to_owned(),
        ));
    }
    Ok(())
}

fn is_valid_mime_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes[1..].iter().all(|b| {
            matches!(
                b,
                b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'!'
                    | b'#'
                    | b'$'
                    | b'&'
                    | b'^'
                    | b'_'
                    | b'.'
                    | b'+'
                    | b'-'
            )
        })
}

/// Strictly validates an `AgentResult` MIME `content_type` against
/// `^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$` and `<= 127` bytes.
pub fn validate_agent_result_content_type(content_type: &str) -> Result<()> {
    if content_type.is_empty() || content_type.len() > MAX_AGENT_RESULT_CONTENT_TYPE_LEN {
        return Err(CliError::Config(format!(
            "invalid AgentResult content_type: length {} out of bounds (1..={MAX_AGENT_RESULT_CONTENT_TYPE_LEN})",
            content_type.len()
        )));
    }
    let Some((ty, sub)) = content_type.split_once('/') else {
        return Err(CliError::Config(
            "invalid AgentResult content_type: expected '<type>/<subtype>'".to_owned(),
        ));
    };
    if !is_valid_mime_segment(ty) || !is_valid_mime_segment(sub) {
        return Err(CliError::Config(
            "invalid AgentResult content_type: violates strict MIME token syntax".to_owned(),
        ));
    }
    Ok(())
}

/// Iteratively verifies that UTF-8 JSON `bytes` do not nest `{...}` / `[...]` containers
/// deeper than `max_depth` without any recursion (defeating stack-overflow poison pills).
///
/// Properly ignores brackets/braces inside quoted JSON string literals and backslash escapes.
pub fn validate_json_nesting_depth(bytes: &[u8], max_depth: usize) -> Result<()> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(CliError::Config(
            "JSON payload is not valid UTF-8".to_owned(),
        ));
    }
    let mut stack: Vec<u8> = Vec::with_capacity(max_depth.min(64));
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if stack.len() >= max_depth {
                    return Err(CliError::Config(format!(
                        "JSON nesting depth exceeds maximum {max_depth}"
                    )));
                }
                stack.push(b'}');
            }
            b'[' => {
                if stack.len() >= max_depth {
                    return Err(CliError::Config(format!(
                        "JSON nesting depth exceeds maximum {max_depth}"
                    )));
                }
                stack.push(b']');
            }
            b'}' | b']' if stack.pop() != Some(b) => {
                return Err(CliError::Config(
                    "mismatched or unexpected closing JSON delimiter".to_owned(),
                ));
            }
            _ => {}
        }
    }
    if in_string || !stack.is_empty() {
        return Err(CliError::Config(
            "unterminated JSON container or string".to_owned(),
        ));
    }
    Ok(())
}

/// Canonical CBOR envelope carried inside `MailBody::AgentResult(Vec<u8>)` (`<= 44 KiB`).
///
/// Wire map (integer keys only, RFC 8949 canonical CBOR, unknown keys rejected fail-closed):
/// - `1`: `v` (`u16`, must equal `1`)
/// - `2`: `app` (`tstr`, `^[a-z0-9][a-z0-9._/-]{0,63}$`)
/// - `3`: `content_type` (`tstr`, strict MIME `type/subtype`, `<= 127` bytes)
/// - `4`: `body` (`bstr`, raw payload bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentResultEnvelope {
    pub version: u16,
    pub app: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl AgentResultEnvelope {
    /// Constructs a validated `v = 1` [`AgentResultEnvelope`].
    pub fn new(
        app: impl Into<String>,
        content_type: impl Into<String>,
        body: Vec<u8>,
    ) -> Result<Self> {
        let app = app.into();
        let content_type = content_type.into();
        validate_agent_result_app(&app)?;
        validate_agent_result_content_type(&content_type)?;
        Ok(Self {
            version: AGENT_RESULT_ENVELOPE_VERSION,
            app,
            content_type,
            body,
        })
    }

    /// Enforces outbound send-time validation (envelope metadata, `<= 44 KiB` encoded CBOR,
    /// JSON syntax + iterative nesting depth `<= 32` when `content_type == "application/json"`,
    /// and valid UTF-8 when `content_type` starts with `"text/"`).
    pub fn validate_for_send(&self) -> Result<()> {
        if self.version != AGENT_RESULT_ENVELOPE_VERSION {
            return Err(CliError::Config(format!(
                "unsupported AgentResult envelope version {} (expected {AGENT_RESULT_ENVELOPE_VERSION})",
                self.version
            )));
        }
        validate_agent_result_app(&self.app)?;
        validate_agent_result_content_type(&self.content_type)?;
        if self.content_type == "application/json" {
            validate_json_nesting_depth(&self.body, MAX_AGENT_RESULT_JSON_DEPTH)?;
            let _: serde_json::Value = serde_json::from_slice(&self.body).map_err(|err| {
                CliError::Config(format!(
                    "AgentResult application/json payload is invalid JSON: {err}"
                ))
            })?;
        } else if self.content_type.starts_with("text/") && std::str::from_utf8(&self.body).is_err()
        {
            return Err(CliError::Config(format!(
                "AgentResult {} payload is not valid UTF-8",
                self.content_type
            )));
        }
        Ok(())
    }

    /// Encodes `self` into canonical integer-keyed RFC 8949 CBOR, failing closed if the total
    /// encoded envelope exceeds [`MAX_AGENT_RESULT_BYTES`] (`44 KiB`).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        if self.version != AGENT_RESULT_ENVELOPE_VERSION {
            return Err(CliError::Config(format!(
                "unsupported AgentResult envelope version {} (expected {AGENT_RESULT_ENVELOPE_VERSION})",
                self.version
            )));
        }
        validate_agent_result_app(&self.app)?;
        validate_agent_result_content_type(&self.content_type)?;

        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u16(self.version))
            .insert(2, cbor_text(self.app.as_str()))
            .insert(3, cbor_text(self.content_type.as_str()))
            .insert(4, cbor_bytes(self.body.as_slice()));
        let encoded = encode_canonical_value_int_keys(&map.build())?;
        if encoded.len() > MAX_AGENT_RESULT_BYTES {
            return Err(CliError::Config(format!(
                "AgentResult CBOR envelope ({} bytes) exceeds maximum {MAX_AGENT_RESULT_BYTES} bytes (never truncated)",
                encoded.len()
            )));
        }
        Ok(encoded)
    }

    /// Decodes a canonical integer-keyed [`AgentResultEnvelope`] fail-closed, rejecting
    /// oversize (`> 44 KiB`), non-canonical CBOR, unknown keys, unsupported versions, and
    /// invalid `app` or `content_type` fields.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_AGENT_RESULT_BYTES {
            return Err(CliError::Config(format!(
                "AgentResult CBOR envelope ({} bytes) exceeds maximum {MAX_AGENT_RESULT_BYTES} bytes",
                bytes.len()
            )));
        }
        let val = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&val)?;
        let version = expect_u16(r.take_required(1)?)?;
        if version != AGENT_RESULT_ENVELOPE_VERSION {
            return Err(CliError::Config(format!(
                "unsupported AgentResult envelope version {version} (expected {AGENT_RESULT_ENVELOPE_VERSION})"
            )));
        }
        let app = expect_text(r.take_required(2)?)?.to_owned();
        validate_agent_result_app(&app)?;
        let content_type = expect_text(r.take_required(3)?)?.to_owned();
        validate_agent_result_content_type(&content_type)?;
        let body = expect_bytes(r.take_required(4)?)?.to_vec();
        r.finish()?;
        Ok(Self {
            version,
            app,
            content_type,
            body,
        })
    }
}

/// Fault-isolated JSON projection of a stored `AgentResult` blob for `api.sock` and
/// `hogman inbox --watch --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedAgentResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    pub envelope_valid: bool,
}

/// Projects raw `AgentResult` bytes into a fault-isolated [`ProjectedAgentResult`].
///
/// Never returns an error or panics on malformed CBOR, invalid envelope fields, invalid JSON,
/// invalid UTF-8, or deeply nested JSON (`> 32` levels): isolates the offending item as
/// `body: None`, `body_b64: Some(...)`, `envelope_valid: false`.
pub fn project_agent_result(raw_bytes: &[u8]) -> ProjectedAgentResult {
    let Ok(env) = AgentResultEnvelope::from_canonical_cbor(raw_bytes) else {
        return ProjectedAgentResult {
            app: None,
            content_type: None,
            body: None,
            body_b64: Some(data_encoding::BASE64.encode(raw_bytes)),
            envelope_valid: false,
        };
    };

    if env.content_type == "application/json" {
        if validate_json_nesting_depth(&env.body, MAX_AGENT_RESULT_JSON_DEPTH).is_ok()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&env.body)
        {
            return ProjectedAgentResult {
                app: Some(env.app),
                content_type: Some(env.content_type),
                body: Some(val),
                body_b64: None,
                envelope_valid: true,
            };
        }
        return ProjectedAgentResult {
            app: Some(env.app),
            content_type: Some(env.content_type),
            body: None,
            body_b64: Some(data_encoding::BASE64.encode(&env.body)),
            envelope_valid: false,
        };
    }

    if env.content_type.starts_with("text/") {
        if let Ok(text) = std::str::from_utf8(&env.body) {
            return ProjectedAgentResult {
                app: Some(env.app),
                content_type: Some(env.content_type),
                body: Some(serde_json::Value::String(text.to_owned())),
                body_b64: None,
                envelope_valid: true,
            };
        }
        return ProjectedAgentResult {
            app: Some(env.app),
            content_type: Some(env.content_type),
            body: None,
            body_b64: Some(data_encoding::BASE64.encode(&env.body)),
            envelope_valid: false,
        };
    }

    ProjectedAgentResult {
        app: Some(env.app),
        content_type: Some(env.content_type),
        body: None,
        body_b64: Some(data_encoding::BASE64.encode(&env.body)),
        envelope_valid: true,
    }
}

/// Metadata for a raw `AgentResult` blob stored separately (`0600`, never rendered raw to TTY).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResultMeta {
    pub sender_pubkey_hex: String,
    pub msg_id_hex: String,
    pub sent_at_unix: i64,
    pub received_at_unix: i64,
    #[serde(default)]
    pub expires_at_unix: u64,
    pub byte_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

impl AgentResultMeta {
    /// Returns the deterministic monotonic cursor `<received_at_unix>:<sender_pubkey_hex>:<msg_id_hex>`
    /// used by [`list_agent_results_filtered`] so pagination remains stable even if an earlier
    /// item is deleted or evicted.
    pub fn cursor(&self) -> String {
        format!(
            "{}:{}:{}",
            self.received_at_unix, self.sender_pubkey_hex, self.msg_id_hex
        )
    }

    fn effective_expires_at_unix(&self) -> u64 {
        if self.expires_at_unix > 0 {
            self.expires_at_unix
        } else {
            (self.received_at_unix.max(0) as u64).saturating_add(AGENT_RESULT_TTL_SECS)
        }
    }
}

fn sort_agent_results_ascending(items: &mut [AgentResultMeta]) {
    items.sort_by(|a, b| {
        a.received_at_unix
            .cmp(&b.received_at_unix)
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentResultsIndexFile {
    version: u16,
    items: Vec<AgentResultMeta>,
}

fn agent_results_dir(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    pen_pobox_dir(root_dir, group_id).join("agent_results")
}

fn agent_results_index_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    agent_results_dir(root_dir, group_id).join("index.json")
}

fn agent_result_file_path(
    root_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<PathBuf> {
    validate_sender_pubkey_hex(sender_pubkey_hex)?;
    Ok(agent_results_dir(root_dir, group_id)
        .join(format!("{sender_pubkey_hex}_{}.bin", hex::encode(msg_id))))
}

fn read_agent_results_index_locked(
    root_dir: &Path,
    group_id: &GroupId,
) -> Result<Vec<AgentResultMeta>> {
    let Some(bytes) = read_private_file_bounded_readonly(
        &agent_results_index_path(root_dir, group_id),
        MAX_AGENT_RESULTS_INDEX_BYTES,
    )?
    else {
        return Ok(Vec::new());
    };
    let mut parsed: AgentResultsIndexFile = serde_json::from_slice(&bytes)
        .map_err(|err| CliError::Config(format!("corrupt agent results index: {err}")))?;
    sort_agent_results_ascending(&mut parsed.items);
    Ok(parsed.items)
}

#[derive(Serialize)]
struct BorrowedAgentResultsIndex<'a> {
    version: u16,
    items: &'a [AgentResultMeta],
}

fn serialize_agent_results_index_bounded(
    items: &mut Vec<AgentResultMeta>,
    max_entries: usize,
    max_total_bin_bytes: usize,
    max_index_bytes: usize,
) -> Result<(Vec<u8>, Vec<AgentResultMeta>)> {
    sort_agent_results_ascending(items);
    let mut evicted = Vec::new();
    if items.len() > max_entries {
        let excess = items.len() - max_entries;
        evicted.extend(items.drain(0..excess));
    }

    // Enforce cumulative `.bin` disk byte cap (evicting oldest-first).
    let mut total_bin_bytes: usize = items
        .iter()
        .fold(0usize, |acc, item| acc.saturating_add(item.byte_len));
    while total_bin_bytes > max_total_bin_bytes && !items.is_empty() {
        let oldest = items.remove(0);
        total_bin_bytes = total_bin_bytes.saturating_sub(oldest.byte_len);
        evicted.push(oldest);
    }

    let serialize_slice = |slice: &[AgentResultMeta]| -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(&BorrowedAgentResultsIndex {
            version: 1,
            items: slice,
        })
        .map_err(|err| CliError::Config(format!("failed serializing agent results index: {err}")))
    };

    let bytes = serialize_slice(items)?;
    if bytes.len() <= max_index_bytes {
        return Ok((bytes, evicted));
    }

    let mut lo = 1usize;
    let mut hi = items.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let probe = serialize_slice(&items[mid..])?;
        if probe.len() <= max_index_bytes {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    evicted.extend(items.drain(0..lo));
    let final_bytes = serialize_slice(items)?;
    if final_bytes.len() > max_index_bytes {
        return Err(CliError::Config(format!(
            "agent results index ({} bytes) exceeds maximum {max_index_bytes}-byte limit",
            final_bytes.len()
        )));
    }
    Ok((final_bytes, evicted))
}

fn wipe_evicted_agent_result_blobs(
    root_dir: &Path,
    group_id: &GroupId,
    evicted: &[AgentResultMeta],
) {
    for ev in evicted {
        if let Ok(msg_id) = decode_lower_hex_fixed::<POBOX_ID_LEN>(&ev.msg_id_hex, "msg_id")
            && let Ok(path) =
                agent_result_file_path(root_dir, group_id, &ev.sender_pubkey_hex, &msg_id)
        {
            let _ = wipe_and_remove_private_file(&path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn store_agent_result_locked_with_limits(
    root_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
    sent_at_unix: i64,
    received_at_unix: i64,
    payload: &[u8],
    max_entries: usize,
    max_total_bin_bytes: usize,
    max_index_bytes: usize,
) -> Result<bool> {
    validate_sender_pubkey_hex(sender_pubkey_hex)?;
    if payload.len() > MAX_AGENT_RESULT_BYTES {
        return Err(CliError::Config(format!(
            "AgentResult payload ({} bytes) exceeds maximum {MAX_AGENT_RESULT_BYTES}",
            payload.len()
        )));
    }
    let path = agent_result_file_path(root_dir, group_id, sender_pubkey_hex, msg_id)?;
    let mut items = read_agent_results_index_locked(root_dir, group_id)?;
    let msg_id_hex = hex::encode(msg_id);
    if items
        .iter()
        .any(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
    {
        return Ok(false);
    }
    let (app, content_type) = match AgentResultEnvelope::from_canonical_cbor(payload) {
        Ok(env) => (Some(env.app), Some(env.content_type)),
        Err(_) => (None, None),
    };
    let expires_at_unix = (received_at_unix.max(0) as u64).saturating_add(AGENT_RESULT_TTL_SECS);
    ensure_private_dir(&agent_results_dir(root_dir, group_id))?;
    atomic_write_private(&path, payload)?;
    items.push(AgentResultMeta {
        sender_pubkey_hex: sender_pubkey_hex.to_owned(),
        msg_id_hex: msg_id_hex.clone(),
        sent_at_unix,
        received_at_unix,
        expires_at_unix,
        byte_len: payload.len(),
        app,
        content_type,
    });
    let (bytes, evicted) = serialize_agent_results_index_bounded(
        &mut items,
        max_entries,
        max_total_bin_bytes,
        max_index_bytes,
    )?;
    if !items
        .iter()
        .any(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
    {
        let _ = wipe_and_remove_private_file(&path);
        return Err(CliError::Config(format!(
            "agent results store cannot fit entry within limits (max_total_bin_bytes={max_total_bin_bytes}, max_index_bytes={max_index_bytes})"
        )));
    }
    atomic_write_private(&agent_results_index_path(root_dir, group_id), &bytes)?;
    wipe_evicted_agent_result_blobs(root_dir, group_id, &evicted);
    Ok(true)
}

/// Persists raw `AgentResult` bytes in a separate sender-scoped `0600` file
/// (`<sender_pubkey_hex>_<msg_id_hex>.bin`) BEFORE calling `/ack`,
/// deduplicated by `(sender_pubkey_hex, msg_id_hex)`, keeping `index.json` sorted by
/// `received_at_unix` ascending, indexing valid envelope `app`/`content_type`/`expires_at_unix`,
/// and evicting oldest entries with zero-wipe before unlink so the pen never exceeds
/// [`MAX_AGENT_RESULTS`] (`500` items), [`MAX_AGENT_RESULTS_TOTAL_BYTES`] (`16 MiB` `.bin` disk
/// usage), or `MAX_AGENT_RESULTS_INDEX_BYTES`. Never logs or renders raw bytes.
pub fn store_agent_result(
    store: &ClientStore,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
    sent_at_unix: i64,
    received_at_unix: i64,
    payload: &[u8],
) -> Result<bool> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    store_agent_result_locked_with_limits(
        store.root_dir(),
        group_id,
        sender_pubkey_hex,
        msg_id,
        sent_at_unix,
        received_at_unix,
        payload,
        MAX_AGENT_RESULTS,
        MAX_AGENT_RESULTS_TOTAL_BYTES,
        MAX_AGENT_RESULTS_INDEX_BYTES,
    )
}

/// Under ONE exclusive `.state.lock`, reloads authoritative `replay.json`, checks
/// `check_and_record` BEFORE persisting, and persists the raw `AgentResult` blob + bounded index
/// strictly BEFORE atomically writing `replay.json`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_and_store_agent_result_atomic(
    store: &ClientStore,
    group_id: &GroupId,
    sender_pk: [u8; 32],
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
    sent_at_unix: i64,
    now_unix: i64,
    payload: &[u8],
) -> Result<bool> {
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    let rp_path = replay_path(store.root_dir(), group_id);
    let mut cache = PoboxReplayCache::load_from_path(&rp_path)?;
    if !cache.check_and_record(sender_pk, *msg_id, sent_at_unix, now_unix)? {
        return Ok(false);
    }
    let _ = store_agent_result_locked_with_limits(
        store.root_dir(),
        group_id,
        sender_pubkey_hex,
        msg_id,
        sent_at_unix,
        now_unix,
        payload,
        MAX_AGENT_RESULTS,
        MAX_AGENT_RESULTS_TOTAL_BYTES,
        MAX_AGENT_RESULTS_INDEX_BYTES,
    )?;
    cache.save_to_path(&rp_path)?;
    Ok(true)
}

/// Zero-wipes and deletes all expired `AgentResult` `.bin` blobs (`expires_at_unix <= now_unix`)
/// for `group_id` and updates `index.json` atomically under exclusive `.state.lock`.
/// Returns the number of expired items swept.
pub fn sweep_expired_agent_results(
    state_dir: &Path,
    group_id: &GroupId,
    now_unix: u64,
) -> Result<usize> {
    let _lock = acquire_state_lock_exclusive(state_dir)?;
    let items = read_agent_results_index_locked(state_dir, group_id)?;
    if items.is_empty() {
        return Ok(0);
    }
    let mut kept = Vec::with_capacity(items.len());
    let mut swept = 0usize;
    for entry in items {
        if entry.effective_expires_at_unix() <= now_unix {
            let msg_id = decode_lower_hex_fixed::<POBOX_ID_LEN>(&entry.msg_id_hex, "msg_id")?;
            let path =
                agent_result_file_path(state_dir, group_id, &entry.sender_pubkey_hex, &msg_id)?;
            wipe_and_remove_private_file(&path)?;
            swept += 1;
        } else {
            kept.push(entry);
        }
    }
    if swept > 0 {
        let (bytes, evicted) = serialize_agent_results_index_bounded(
            &mut kept,
            MAX_AGENT_RESULTS,
            MAX_AGENT_RESULTS_TOTAL_BYTES,
            MAX_AGENT_RESULTS_INDEX_BYTES,
        )?;
        atomic_write_private(&agent_results_index_path(state_dir, group_id), &bytes)?;
        wipe_evicted_agent_result_blobs(state_dir, group_id, &evicted);
    }
    Ok(swept)
}

/// Sender-scoped deletion of one local `AgentResult` blob: under exclusive `.state.lock`,
/// zero-wipes & removes `<sender_hex>_<msg_id_hex>.bin`, removes the matching index entry, and
/// ensures `(sender_peer_id, msg_id)` is tombstoned in `replay.json` if absent (closing the
/// crash-between-index-and-replay resurrection window).
///
/// Returns `Ok(true)` if the blob or index entry existed and was deleted, `Ok(false)` otherwise.
pub fn delete_agent_result(
    state_dir: &Path,
    group_id: &GroupId,
    sender_peer_id: &Ed25519PublicKey,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<bool> {
    let sender_pubkey_hex = sender_peer_id.to_hex();
    let sender_pk_bytes = *sender_peer_id.as_bytes();
    let msg_id_hex = hex::encode(msg_id);
    let path = agent_result_file_path(state_dir, group_id, &sender_pubkey_hex, msg_id)?;

    let _lock = acquire_state_lock_exclusive(state_dir)?;
    let file_existed = match path.symlink_metadata() {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    if file_existed {
        wipe_and_remove_private_file(&path)?;
    }

    let mut items = read_agent_results_index_locked(state_dir, group_id)?;
    let mut removed_meta: Option<AgentResultMeta> = None;
    if let Some(pos) = items
        .iter()
        .position(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
    {
        removed_meta = Some(items.remove(pos));
        let (bytes, evicted) = serialize_agent_results_index_bounded(
            &mut items,
            MAX_AGENT_RESULTS,
            MAX_AGENT_RESULTS_TOTAL_BYTES,
            MAX_AGENT_RESULTS_INDEX_BYTES,
        )?;
        atomic_write_private(&agent_results_index_path(state_dir, group_id), &bytes)?;
        wipe_evicted_agent_result_blobs(state_dir, group_id, &evicted);
    }

    let existed = file_existed || removed_meta.is_some();
    if existed {
        let tombstone_ts = removed_meta
            .as_ref()
            .map(|m| m.sent_at_unix)
            .unwrap_or_else(crate::ops::unix_now_secs);
        let rp_path = replay_path(state_dir, group_id);
        let mut cache = PoboxReplayCache::load_from_path(&rp_path)?;
        if cache.ensure_tombstone(sender_pk_bytes, *msg_id, tombstone_ts)? {
            cache.save_to_path(&rp_path)?;
        }
    }

    Ok(existed)
}

enum ParsedAgentResultCursor {
    Composite {
        received_at_unix: i64,
        sender_pubkey_hex: String,
        msg_id_hex: String,
    },
    SenderMsg {
        sender_pubkey_hex: String,
        msg_id_hex: String,
    },
    MsgId(String),
}

fn parse_agent_result_cursor(raw: &str) -> Result<ParsedAgentResultCursor> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Config(
            "since cursor must not be empty".to_owned(),
        ));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [ts_str, sender, msg] => {
            let received_at_unix = ts_str.parse::<i64>().map_err(|_| {
                CliError::Config("invalid since cursor timestamp component".to_owned())
            })?;
            validate_sender_pubkey_hex(sender)?;
            if !is_lower_hex_of_len(msg, POBOX_ID_LEN * 2) {
                return Err(CliError::Config(
                    "invalid since cursor msg_id component: expected 32 lowercase hex chars"
                        .to_owned(),
                ));
            }
            Ok(ParsedAgentResultCursor::Composite {
                received_at_unix,
                sender_pubkey_hex: (*sender).to_owned(),
                msg_id_hex: (*msg).to_owned(),
            })
        }
        [sender, msg] => {
            validate_sender_pubkey_hex(sender)?;
            if !is_lower_hex_of_len(msg, POBOX_ID_LEN * 2) {
                return Err(CliError::Config(
                    "invalid since cursor msg_id component: expected 32 lowercase hex chars"
                        .to_owned(),
                ));
            }
            Ok(ParsedAgentResultCursor::SenderMsg {
                sender_pubkey_hex: (*sender).to_owned(),
                msg_id_hex: (*msg).to_owned(),
            })
        }
        [msg] => {
            if !is_lower_hex_of_len(msg, POBOX_ID_LEN * 2) {
                return Err(CliError::Config(
                    "invalid since cursor: expected 32-hex msg_id or <ts>:<sender>:<msg_id>"
                        .to_owned(),
                ));
            }
            Ok(ParsedAgentResultCursor::MsgId((*msg).to_owned()))
        }
        _ => Err(CliError::Config(
            "invalid since cursor syntax: expected <msg_id>, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
                .to_owned(),
        )),
    }
}

/// Queries indexed [`AgentResultMeta`] entries sorted by `received_at_unix` ascending,
/// filtering by indexed `app`, optional `since_cursor`, and optional `limit` **strictly from
/// `index.json` without reading any `.bin` files from disk**.
pub fn list_agent_results_filtered(
    state_dir: &Path,
    group_id: &GroupId,
    app_filter: Option<&str>,
    since_cursor: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<AgentResultMeta>> {
    if let Some(app) = app_filter {
        validate_agent_result_app(app)?;
    }
    let parsed_cursor = since_cursor.map(parse_agent_result_cursor).transpose()?;

    let _lock = acquire_state_lock_shared(state_dir)?;
    let items = read_agent_results_index_locked(state_dir, group_id)?;

    // Apply cursor over the full sorted index first so cursor positions stay consistent even
    // when combined with `app_filter`.
    let after_cursor: Vec<AgentResultMeta> = match parsed_cursor {
        None => items,
        Some(ParsedAgentResultCursor::Composite {
            received_at_unix,
            sender_pubkey_hex,
            msg_id_hex,
        }) => items
            .into_iter()
            .filter(|item| {
                (
                    item.received_at_unix,
                    item.sender_pubkey_hex.as_str(),
                    item.msg_id_hex.as_str(),
                ) > (
                    received_at_unix,
                    sender_pubkey_hex.as_str(),
                    msg_id_hex.as_str(),
                )
            })
            .collect(),
        Some(ParsedAgentResultCursor::SenderMsg {
            sender_pubkey_hex,
            msg_id_hex,
        }) => {
            if let Some(pos) = items.iter().position(|item| {
                item.sender_pubkey_hex == sender_pubkey_hex && item.msg_id_hex == msg_id_hex
            }) {
                items.into_iter().skip(pos + 1).collect()
            } else {
                return Err(CliError::Config(format!(
                    "since cursor '{sender_pubkey_hex}:{msg_id_hex}' not found in local agent results"
                )));
            }
        }
        Some(ParsedAgentResultCursor::MsgId(msg_id_hex)) => {
            if let Some(pos) = items.iter().rposition(|item| item.msg_id_hex == msg_id_hex) {
                items.into_iter().skip(pos + 1).collect()
            } else {
                return Err(CliError::Config(format!(
                    "since cursor '{msg_id_hex}' not found in local agent results"
                )));
            }
        }
    };

    let mut filtered: Vec<AgentResultMeta> = match app_filter {
        Some(app) => after_cursor
            .into_iter()
            .filter(|item| item.app.as_deref() == Some(app))
            .collect(),
        None => after_cursor,
    };

    if let Some(max_items) = limit {
        filtered.truncate(max_items);
    }
    Ok(filtered)
}

/// Lists metadata for all locally stored `AgentResult` blobs for `group_id`.
pub fn list_agent_results(store: &ClientStore, group_id: &GroupId) -> Result<Vec<AgentResultMeta>> {
    let _lock = acquire_state_lock_shared(store.root_dir())?;
    read_agent_results_index_locked(store.root_dir(), group_id)
}

/// Loads raw `AgentResult` bytes from its sender-scoped private `0600` file rooted at `state_dir`.
pub fn load_agent_result_bytes_in_dir(
    state_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let path = agent_result_file_path(state_dir, group_id, sender_pubkey_hex, msg_id)?;
    let _lock = acquire_state_lock_shared(state_dir)?;
    read_private_file_bounded_readonly(&path, MAX_AGENT_RESULT_BYTES)
}

/// Loads raw `AgentResult` bytes from its sender-scoped private `0600` file.
pub fn load_agent_result_bytes(
    store: &ClientStore,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id: &[u8; POBOX_ID_LEN],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    load_agent_result_bytes_in_dir(store.root_dir(), group_id, sender_pubkey_hex, msg_id)
}

// ---------------------------------------------------------------------------
// 5. Local sent DM echo store (`0600` `<state_dir>/pobox/<gid>/sent_dms.json`)
// ---------------------------------------------------------------------------

/// Local echo entry for a Direct Message sent from this device, persisted separately in
/// `<state_dir>/pobox/<gid>/sent_dms.json` (`0600`, bounded to last [`MAX_SENT_DM_ENTRIES`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentDmEntry {
    pub msg_id_hex: String,
    pub recipient: String,
    pub sent_at_unix: i64,
    pub body_text: String,
    pub delivered_devices: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSentDmsFile {
    version: u16,
    entries: Vec<SentDmEntry>,
}

fn sent_dms_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    pen_pobox_dir(root_dir, group_id).join("sent_dms.json")
}

fn read_sent_dms_locked(root_dir: &Path, group_id: &GroupId) -> Result<Vec<SentDmEntry>> {
    let Some(bytes) = read_private_file_bounded_readonly(
        &sent_dms_path(root_dir, group_id),
        MAX_SENT_DMS_FILE_BYTES,
    )?
    else {
        return Ok(Vec::new());
    };
    let parsed: PersistedSentDmsFile = serde_json::from_slice(&bytes)
        .map_err(|err| CliError::Config(format!("corrupt PO Box sent_dms.json: {err}")))?;
    Ok(parsed.entries)
}

#[derive(Serialize)]
struct BorrowedSentDmsFile<'a> {
    version: u16,
    entries: &'a [SentDmEntry],
}

fn write_sent_dms_locked(
    root_dir: &Path,
    group_id: &GroupId,
    entries: &mut Vec<SentDmEntry>,
) -> Result<()> {
    if entries.len() > MAX_SENT_DM_ENTRIES {
        let excess = entries.len() - MAX_SENT_DM_ENTRIES;
        entries.drain(0..excess);
    }
    let serialize_slice = |slice: &[SentDmEntry]| -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(&BorrowedSentDmsFile {
            version: 1,
            entries: slice,
        })
        .map_err(|err| CliError::Config(format!("failed serializing PO Box sent_dms.json: {err}")))
    };
    let mut bytes = serialize_slice(entries)?;
    if bytes.len() > MAX_SENT_DMS_FILE_BYTES {
        let mut lo = 1usize;
        let mut hi = entries.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let probe = serialize_slice(&entries[mid..])?;
            if probe.len() <= MAX_SENT_DMS_FILE_BYTES {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        entries.drain(0..lo);
        bytes = serialize_slice(entries)?;
        if bytes.len() > MAX_SENT_DMS_FILE_BYTES {
            return Err(CliError::Config(format!(
                "PO Box sent_dms.json ({} bytes) exceeds maximum {MAX_SENT_DMS_FILE_BYTES}-byte limit",
                bytes.len()
            )));
        }
    }
    atomic_write_private(&sent_dms_path(root_dir, group_id), &bytes)
}

/// Appends one local sent DM echo record to `<state_dir>/pobox/<gid>/sent_dms.json` (`0600`),
/// deduplicating by `msg_id_hex` and keeping only the most recent [`MAX_SENT_DM_ENTRIES`] items
/// strictly below `MAX_SENT_DMS_FILE_BYTES`.
pub fn append_sent_dm_entry(
    store: &ClientStore,
    group_id: &GroupId,
    entry: SentDmEntry,
) -> Result<()> {
    if !is_lower_hex_of_len(&entry.msg_id_hex, POBOX_ID_LEN * 2) {
        return Err(CliError::Config(
            "sent DM entry msg_id_hex must be 32 lowercase hex chars".to_owned(),
        ));
    }
    if entry.recipient.trim().is_empty() {
        return Err(CliError::Config(
            "sent DM entry recipient must not be empty".to_owned(),
        ));
    }
    let _lock = acquire_state_lock_exclusive(store.root_dir())?;
    ensure_private_dir(&pen_pobox_dir(store.root_dir(), group_id))?;
    let mut entries = read_sent_dms_locked(store.root_dir(), group_id)?;
    if entries.iter().any(|e| e.msg_id_hex == entry.msg_id_hex) {
        return Ok(());
    }
    entries.push(entry);
    write_sent_dms_locked(store.root_dir(), group_id, &mut entries)
}

/// Lists all locally persisted sent DM echo entries for `group_id`.
pub fn list_sent_dm_entries(store: &ClientStore, group_id: &GroupId) -> Result<Vec<SentDmEntry>> {
    let _lock = acquire_state_lock_shared(store.root_dir())?;
    read_sent_dms_locked(store.root_dir(), group_id)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::state::{InMemoryKeychain, open_device_keychains};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_store_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hogman-pobox-state-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn msg_id_from_u64(n: u64) -> [u8; POBOX_ID_LEN] {
        let mut out = [0u8; POBOX_ID_LEN];
        out[8..].copy_from_slice(&n.to_be_bytes());
        out
    }

    #[test]
    fn door_secret_save_load_delete_and_startup_sweep() {
        let dir = temp_store_dir("door-sweep");
        let store = ClientStore::open(dir.clone()).unwrap();
        let kc = open_device_keychains(&dir).unwrap();
        let gid = GroupId([0x33; 32]);

        let expired = StoredDoorSecret {
            door_id: [0x11; POBOX_ID_LEN],
            group_id: gid,
            door_dk: vec![0xaa; 64],
            door_secret: DoorSecret::from_bytes([0xbb; POBOX_ID_LEN]),
            expires_at_unix: 1_000,
            door_open_payload_cbor: vec![0x01, 0x02, 0x03],
        };
        let live = StoredDoorSecret {
            door_id: [0x22; POBOX_ID_LEN],
            group_id: gid,
            door_dk: vec![0xcc; 64],
            door_secret: DoorSecret::from_bytes([0xdd; POBOX_ID_LEN]),
            expires_at_unix: 2_000,
            door_open_payload_cbor: vec![0x04, 0x05],
        };

        save_door_secret(&store, &kc, &expired).unwrap();
        save_door_secret(&store, &kc, &live).unwrap();

        // Debug representation must redact secrets.
        let dbg = format!("{expired:?}");
        assert!(dbg.contains("door_dk: \"<redacted>\""));
        assert!(dbg.contains("door_secret: \"<redacted>\""));
        assert!(!dbg.contains(&hex::encode([0xAAu8; 32])));
        assert!(!dbg.contains(&hex::encode([0xBBu8; 32])));
        assert!(!dbg.contains("bbbb"));
        assert!(!dbg.contains("aaaa"));

        // Index file contains NO secrets and is 0600 on Unix.
        let index_path = doors_index_path(&dir);
        let index_text = fs::read_to_string(&index_path).unwrap();
        assert!(!index_text.contains(&hex::encode(expired.door_secret.as_bytes())));
        assert!(!index_text.contains(&hex::encode(&expired.door_dk)));
        assert!(!index_text.contains(&hex::encode(live.door_secret.as_bytes())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&index_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Round-trip load.
        let loaded = load_door_secret(&kc, &expired.door_id).unwrap().unwrap();
        assert_eq!(loaded.door_id, expired.door_id);
        assert_eq!(loaded.group_id, gid);
        assert_eq!(loaded.door_dk, expired.door_dk);
        assert_eq!(loaded.door_secret, expired.door_secret);
        assert_eq!(loaded.expires_at_unix, expired.expires_at_unix);
        assert_eq!(
            loaded.door_open_payload_cbor,
            expired.door_open_payload_cbor
        );

        // Sweep at t = 1_500 deletes expired only.
        assert_eq!(sweep_expired_door_keys(&store, &kc, 1_500).unwrap(), 1);
        assert!(load_door_secret(&kc, &expired.door_id).unwrap().is_none());
        assert!(load_door_secret(&kc, &live.door_id).unwrap().is_some());
        assert_eq!(list_door_index(&store).unwrap().len(), 1);

        // Explicit delete clears live door.
        delete_door_secret(&store, &kc, &live.door_id).unwrap();
        assert!(load_door_secret(&kc, &live.door_id).unwrap().is_none());
        assert!(list_door_index(&store).unwrap().is_empty());

        // Also test InMemoryKeychain works identically.
        let mem_kc = InMemoryKeychain::new();
        save_door_secret(&store, &mem_kc, &live).unwrap();
        assert!(load_door_secret(&mem_kc, &live.door_id).unwrap().is_some());
        assert_eq!(sweep_expired_door_keys(&store, &mem_kc, 2_000).unwrap(), 1);
        assert!(load_door_secret(&mem_kc, &live.door_id).unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_cache_persists_dedups_and_prunes_8_days() {
        let dir = temp_store_dir("replay-persist");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender = [0x01; 32];
        let now = 10_000_000i64;

        let mut cache = PoboxReplayCache::new();
        assert!(
            cache
                .check_and_record(sender, msg_id_from_u64(1), now - 60, now)
                .unwrap()
        );
        // Duplicate rejected
        assert!(
            !cache
                .check_and_record(sender, msg_id_from_u64(1), now - 50, now)
                .unwrap()
        );
        // Older than 8 days rejected immediately
        assert!(
            !cache
                .check_and_record(
                    sender,
                    msg_id_from_u64(2),
                    now - POBOX_REPLAY_RETENTION_SECS - 1,
                    now
                )
                .unwrap()
        );
        cache.save(&store, &gid).unwrap();

        // Reload and verify duplicate is still rejected across restart
        let mut reloaded = PoboxReplayCache::load(&store, &gid).unwrap();
        assert_eq!(reloaded.total_entries(), 1);
        assert!(
            !reloaded
                .check_and_record(sender, msg_id_from_u64(1), now - 60, now)
                .unwrap()
        );
        // Advance past 8 days -> pruned
        reloaded.prune(now + POBOX_REPLAY_RETENTION_SECS).unwrap();
        assert_eq!(reloaded.total_entries(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_cache_fails_closed_on_backward_clock_jump_without_wiping() {
        let dir = temp_store_dir("replay-clock-jump");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender = [0x42; 32];
        let real_now = 10_000_000i64;
        let jumped_now = real_now + 10 * 86_400;

        let mut cache = PoboxReplayCache::new();
        assert!(
            cache
                .check_and_record(sender, msg_id_from_u64(1), real_now - 30, real_now)
                .unwrap()
        );
        // Simulate a +10 day forward clock jump recorded on disk.
        assert!(
            cache
                .check_and_record(sender, msg_id_from_u64(2), jumped_now - 10, jumped_now)
                .unwrap()
        );
        cache.save(&store, &gid).unwrap();

        // Reload after clock resets back to real_now -> must fail closed and preserve entries.
        let mut reloaded = PoboxReplayCache::load(&store, &gid).unwrap();
        assert_eq!(reloaded.max_now_seen_unix, jumped_now);
        assert_eq!(reloaded.total_entries(), 1);
        let err_msg = reloaded.prune(real_now).unwrap_err().to_string();
        assert!(
            err_msg.contains("hogman inbox --reset-clock-guard"),
            "unexpected msg: {err_msg}"
        );
        assert!(
            !err_msg.contains("delete"),
            "error must not advise deleting replay.json: {err_msg}"
        );
        assert!(
            reloaded
                .check_and_record(sender, msg_id_from_u64(3), real_now, real_now)
                .is_err()
        );
        assert_eq!(reloaded.total_entries(), 1);
        assert_eq!(reloaded.max_now_seen_unix, jumped_now);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_clock_watermark_lowers_only_watermark_and_preserves_entries_and_floors() {
        let dir = temp_store_dir("replay-reset-clock");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender = [0x55; 32];
        let real_now = 10_000_000i64;
        let jumped_now = real_now + 10 * 86_400;

        let mut cache = PoboxReplayCache::new();
        // Force an eviction floor for `sender` with small per-sender cap.
        assert!(
            cache
                .check_and_record_with_limits(
                    sender,
                    msg_id_from_u64(1),
                    real_now - 100,
                    real_now,
                    1,
                    10
                )
                .unwrap()
        );
        assert!(
            cache
                .check_and_record_with_limits(
                    sender,
                    msg_id_from_u64(2),
                    real_now - 10,
                    real_now,
                    1,
                    10
                )
                .unwrap()
        );
        assert_eq!(cache.min_accepted_sent_at(&sender), Some(real_now - 100));
        // Simulate forward clock jump.
        cache.max_now_seen_unix = jumped_now;
        cache.save(&store, &gid).unwrap();

        let (old, new) = reset_clock_watermark(&store, &gid, real_now).unwrap();
        assert_eq!(old, jumped_now);
        assert_eq!(new, real_now);

        // Calling reset when watermark is already <= now does not raise it.
        let (old2, new2) = reset_clock_watermark(&store, &gid, real_now + 500).unwrap();
        assert_eq!(old2, real_now);
        assert_eq!(new2, real_now);

        let mut reloaded = PoboxReplayCache::load(&store, &gid).unwrap();
        assert_eq!(reloaded.max_now_seen_unix, real_now);
        assert_eq!(reloaded.total_entries(), 1);
        assert_eq!(reloaded.min_accepted_sent_at(&sender), Some(real_now - 100));
        // Duplicate msg_id=2 and below-floor ts are still rejected after reset.
        assert!(
            !reloaded
                .check_and_record(sender, msg_id_from_u64(2), real_now - 10, real_now)
                .unwrap()
        );
        assert!(
            !reloaded
                .check_and_record(sender, msg_id_from_u64(3), real_now - 100, real_now)
                .unwrap()
        );
        // Fresh message at real_now now succeeds.
        assert!(
            reloaded
                .check_and_record(sender, msg_id_from_u64(4), real_now, real_now)
                .unwrap()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_cache_evicts_min_ts_msg_id_and_rejects_ties() {
        let mut cache = PoboxReplayCache::new();
        let sender = [0xaa; 32];
        let now = 5_000_000i64;

        // Fill per-sender cap of 3 with two entries tied at ts=100 and one at ts=200
        assert!(
            cache
                .check_and_record_with_limits(sender, msg_id_from_u64(10), now - 200, now, 3, 100)
                .unwrap()
        );
        assert!(
            cache
                .check_and_record_with_limits(sender, msg_id_from_u64(20), now - 200, now, 3, 100)
                .unwrap()
        );
        assert!(
            cache
                .check_and_record_with_limits(sender, msg_id_from_u64(30), now - 100, now, 3, 100)
                .unwrap()
        );

        // New message tied with min_ts (now - 200) is rejected
        assert!(
            !cache
                .check_and_record_with_limits(sender, msg_id_from_u64(40), now - 200, now, 3, 100)
                .unwrap()
        );

        // Newer message evicts (now - 200, msg_id=10) and bumps min_accepted_sent_at to now - 200
        assert!(
            cache
                .check_and_record_with_limits(sender, msg_id_from_u64(50), now - 50, now, 3, 100)
                .unwrap()
        );
        assert_eq!(cache.min_accepted_sent_at(&sender), Some(now - 200));

        // Even a distinct msg_id at ts == min_accepted_sent_at is rejected (tie rule)
        assert!(
            !cache
                .check_and_record_with_limits(sender, msg_id_from_u64(60), now - 200, now, 3, 100)
                .unwrap()
        );
        // Replaying the evicted msg_id is rejected
        assert!(
            !cache
                .check_and_record_with_limits(sender, msg_id_from_u64(10), now - 200, now, 3, 100)
                .unwrap()
        );
    }

    #[test]
    fn replay_cache_tightens_per_sender_cap_at_pen_cap_and_fails_closed() {
        let mut cache = PoboxReplayCache::new();
        let now = 5_000_000i64;
        // Real caps check: 25 senders * 2000 = 50_000; 26th sender tightens each to 50_000/26 = 1923.
        for s in 0u8..25 {
            let mut sender = [0u8; 32];
            sender[0] = s;
            for i in 0u64..2_000 {
                assert!(
                    cache
                        .check_and_record(sender, msg_id_from_u64(i), now - 5_000 + i as i64, now)
                        .unwrap()
                );
            }
        }
        assert_eq!(cache.total_entries(), MAX_REPLAY_PER_PEN);

        let mut sender26 = [0u8; 32];
        sender26[0] = 25;
        assert!(
            cache
                .check_and_record(sender26, msg_id_from_u64(1), now, now)
                .unwrap()
        );
        let tightened = MAX_REPLAY_PER_PEN / 26;
        assert_eq!(cache.total_entries(), 25 * tightened + 1);
        for s in 0u8..25 {
            let mut sender = [0u8; 32];
            sender[0] = s;
            let evicted_max_ts = now - 5_000 + (2_000 - tightened - 1) as i64;
            assert_eq!(cache.min_accepted_sent_at(&sender), Some(evicted_max_ts));
        }

        // Fail closed when active_senders > max_per_pen
        let mut small = PoboxReplayCache::new();
        for s in 0u8..2 {
            assert!(
                small
                    .check_and_record_with_limits([s; 32], msg_id_from_u64(1), now, now, 2, 2)
                    .unwrap()
            );
        }
        assert!(
            small
                .check_and_record_with_limits([9u8; 32], msg_id_from_u64(1), now, now, 2, 2)
                .is_err()
        );
    }

    #[test]
    fn sealed_secret_store_read_delete_and_sweeps_ttl() {
        let dir = temp_store_dir("sealed-secret");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_hex = hex::encode([0x11; 32]);
        let msg_a = [0x0a; POBOX_ID_LEN];
        let msg_b = [0x0b; POBOX_ID_LEN];
        let sealed_a = vec![0xde; 128];
        let sealed_b = vec![0xad; 64];

        store_sealed_secret(&store, &gid, &sender_hex, &msg_a, &sealed_a, 1_000).unwrap();
        store_sealed_secret(&store, &gid, &sender_hex, &msg_b, &sealed_b, 5_000).unwrap();
        assert_eq!(list_sealed_secrets(&store, &gid).unwrap().len(), 2);

        // Read msg_a -> returns exact bytes and preserves sealed file.
        let (meta_a, data_a) = read_sealed_secret(&store, &gid, &msg_a).unwrap().unwrap();
        assert_eq!(meta_a.sender_pubkey_hex, sender_hex);
        assert_eq!(data_a.as_slice(), sealed_a.as_slice());
        assert!(
            sealed_secret_file_path(&dir, &gid, &sender_hex, &msg_a)
                .unwrap()
                .exists()
        );

        // Explicit delete wipes msg_a and removes its index entry.
        assert!(delete_sealed_secret(&store, &gid, &sender_hex, &msg_a).unwrap());
        assert!(!delete_sealed_secret(&store, &gid, &sender_hex, &msg_a).unwrap());
        assert!(read_sealed_secret(&store, &gid, &msg_a).unwrap().is_none());
        assert!(
            !sealed_secret_file_path(&dir, &gid, &sender_hex, &msg_a)
                .unwrap()
                .exists()
        );

        // Sweep at t = 5_000 removes expired msg_b.
        assert_eq!(
            sweep_expired_sealed_secrets(&store, &gid, 5_000).unwrap(),
            1
        );
        assert!(list_sealed_secrets(&store, &gid).unwrap().is_empty());
        assert!(
            !sealed_secret_file_path(&dir, &gid, &sender_hex, &msg_b)
                .unwrap()
                .exists()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sender_scoped_sealed_secrets_and_agent_results_do_not_collide() {
        let dir = temp_store_dir("sender-scope");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_a = hex::encode([0xaa; 32]);
        let sender_b = hex::encode([0xbb; 32]);
        let shared_msg_id = [0x42; POBOX_ID_LEN];

        // Path traversal / non-hex sender rejected cleanly.
        assert!(
            store_sealed_secret(&store, &gid, "../evil", &shared_msg_id, b"nope", 9_999).is_err()
        );
        assert!(
            store_agent_result(&store, &gid, "../evil", &shared_msg_id, 1, 2, b"nope").is_err()
        );

        // Two distinct senders with the same msg_id do not overwrite each other's sealed secrets.
        store_sealed_secret(
            &store,
            &gid,
            &sender_a,
            &shared_msg_id,
            b"sealed-from-a",
            9_999,
        )
        .unwrap();
        store_sealed_secret(
            &store,
            &gid,
            &sender_b,
            &shared_msg_id,
            b"sealed-from-b",
            9_999,
        )
        .unwrap();
        assert_eq!(list_sealed_secrets(&store, &gid).unwrap().len(), 2);
        let path_a = sealed_secret_file_path(&dir, &gid, &sender_a, &shared_msg_id).unwrap();
        let path_b = sealed_secret_file_path(&dir, &gid, &sender_b, &shared_msg_id).unwrap();
        assert_ne!(path_a, path_b);
        assert_eq!(fs::read(&path_a).unwrap(), b"sealed-from-a");
        assert_eq!(fs::read(&path_b).unwrap(), b"sealed-from-b");

        // read_sealed_secret fails closed when msg_id is ambiguous across two senders.
        let ambig_err = read_sealed_secret(&store, &gid, &shared_msg_id)
            .expect_err("ambiguous msg_id must fail closed");
        let err_msg = ambig_err.to_string();
        assert!(err_msg.contains(&sender_a[..12]));
        assert!(err_msg.contains(&sender_b[..12]));

        // Deleting sender_a leaves sender_b intact and unambiguous.
        assert!(delete_sealed_secret(&store, &gid, &sender_a, &shared_msg_id).unwrap());
        let (remaining_meta, remaining_data) = read_sealed_secret(&store, &gid, &shared_msg_id)
            .unwrap()
            .unwrap();
        assert_eq!(remaining_meta.sender_pubkey_hex, sender_b);
        assert_eq!(remaining_data.as_slice(), b"sealed-from-b");

        // Two distinct senders with the same msg_id do not overwrite each other's agent results.
        assert!(
            store_agent_result(&store, &gid, &sender_a, &shared_msg_id, 10, 11, b"out-a").unwrap()
        );
        assert!(
            store_agent_result(&store, &gid, &sender_b, &shared_msg_id, 10, 11, b"out-b").unwrap()
        );
        assert_eq!(
            load_agent_result_bytes(&store, &gid, &sender_a, &shared_msg_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"out-a"
        );
        assert_eq!(
            load_agent_result_bytes(&store, &gid, &sender_b, &shared_msg_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"out-b"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inbox_dedups_tracks_shout_cursor_and_isolates_agent_results() {
        let dir = temp_store_dir("inbox");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender = [0x77; 32];
        let sender_hex = hex::encode(sender);
        let msg_id = [0x88; POBOX_ID_LEN];
        let msg_id_hex = hex::encode(msg_id);

        let e1 = InboxEntry {
            kind: InboxKind::DirectText,
            sender_pubkey_hex: sender_hex.clone(),
            msg_id_hex: msg_id_hex.clone(),
            sent_at_unix: 100,
            received_at_unix: 101,
            shout_seq: None,
            body_text: "hello".to_owned(),
        };
        let e2 = InboxEntry {
            kind: InboxKind::Shout,
            sender_pubkey_hex: sender_hex.clone(),
            msg_id_hex: hex::encode([0x89; POBOX_ID_LEN]),
            sent_at_unix: 102,
            received_at_unix: 103,
            shout_seq: Some(4),
            body_text: "hi pen".to_owned(),
        };

        assert_eq!(
            append_inbox_entries(&store, &gid, &[e1.clone(), e2]).unwrap(),
            2
        );
        // Duplicate (sender, msg_id) ignored
        assert_eq!(append_inbox_entries(&store, &gid, &[e1]).unwrap(), 0);
        assert_eq!(list_inbox_entries(&store, &gid).unwrap().len(), 2);

        // Monotonic shout cursor
        assert_eq!(get_shout_cursor(&store, &gid).unwrap(), 0);
        assert_eq!(advance_shout_cursor(&store, &gid, 4).unwrap(), 4);
        assert_eq!(advance_shout_cursor(&store, &gid, 2).unwrap(), 4);
        assert_eq!(get_shout_cursor(&store, &gid).unwrap(), 4);

        // AgentResult stored separately from text inbox
        let raw_payload = b"\x00\xffbinary-agent-output".to_vec();
        assert!(
            store_agent_result(&store, &gid, &sender_hex, &msg_id, 100, 101, &raw_payload).unwrap()
        );
        assert!(
            !store_agent_result(&store, &gid, &sender_hex, &msg_id, 100, 101, &raw_payload)
                .unwrap()
        );
        assert_eq!(list_agent_results(&store, &gid).unwrap().len(), 1);
        assert_eq!(
            load_agent_result_bytes(&store, &gid, &sender_hex, &msg_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            raw_payload.as_slice()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sent_dm_entries_persist_private_dedup_and_bound_to_500() {
        let dir = temp_store_dir("sent-dms");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();

        assert!(list_sent_dm_entries(&store, &gid).unwrap().is_empty());

        let first = SentDmEntry {
            msg_id_hex: hex::encode(msg_id_from_u64(1)),
            recipient: "bob".to_owned(),
            sent_at_unix: 1_700_000_001,
            body_text: "hello bob".to_owned(),
            delivered_devices: 2,
        };
        append_sent_dm_entry(&store, &gid, first.clone()).unwrap();
        // Duplicate msg_id_hex is ignored.
        append_sent_dm_entry(&store, &gid, first.clone()).unwrap();
        let loaded = list_sent_dm_entries(&store, &gid).unwrap();
        assert_eq!(loaded, vec![first]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = sent_dms_path(&dir, &gid);
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Appending past MAX_SENT_DM_ENTRIES retains only the newest 500 entries.
        for i in 2u64..=(MAX_SENT_DM_ENTRIES as u64 + 15) {
            append_sent_dm_entry(
                &store,
                &gid,
                SentDmEntry {
                    msg_id_hex: hex::encode(msg_id_from_u64(i)),
                    recipient: "carol".to_owned(),
                    sent_at_unix: 1_700_000_000 + i as i64,
                    body_text: format!("msg {i}"),
                    delivered_devices: 1,
                },
            )
            .unwrap();
        }
        let bounded = list_sent_dm_entries(&store, &gid).unwrap();
        assert_eq!(bounded.len(), MAX_SENT_DM_ENTRIES);
        assert_eq!(bounded[0].body_text, "msg 16");
        assert_eq!(
            bounded[MAX_SENT_DM_ENTRIES - 1].body_text,
            format!("msg {}", MAX_SENT_DM_ENTRIES + 15)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cc03_bounded_eviction_never_exceeds_read_caps_and_unlinks_evicted_blobs() {
        let dir = temp_store_dir("cc03-bounded");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_hex = hex::encode([0x33; 32]);

        // 1. Inbox bounded by BOTH count and byte cap; read_inbox_locked always succeeds.
        let mut batch = Vec::new();
        for i in 1u64..=10 {
            batch.push(InboxEntry {
                kind: InboxKind::DirectText,
                sender_pubkey_hex: sender_hex.clone(),
                msg_id_hex: hex::encode(msg_id_from_u64(i)),
                sent_at_unix: 1_000 + i as i64,
                received_at_unix: 1_000 + i as i64,
                shout_seq: None,
                body_text: format!("msg-{i}-{}", "x".repeat(400)),
            });
        }
        let tight_inbox_cap = 2_000usize;
        {
            let _lock = acquire_state_lock_exclusive(store.root_dir()).unwrap();
            append_inbox_entries_locked_with_limits(
                store.root_dir(),
                &gid,
                &batch,
                None,
                5,
                tight_inbox_cap,
            )
            .unwrap();
        }
        let inbox_bytes = fs::read(inbox_path(&dir, &gid)).unwrap();
        assert!(
            inbox_bytes.len() <= tight_inbox_cap,
            "inbox.json ({} bytes) exceeded cap {tight_inbox_cap}",
            inbox_bytes.len()
        );
        let retained_inbox = list_inbox_entries(&store, &gid).unwrap();
        assert!(!retained_inbox.is_empty() && retained_inbox.len() <= 5);
        // Newest entry (msg-10) MUST be retained while oldest (msg-1) was evicted.
        assert!(
            retained_inbox
                .last()
                .unwrap()
                .body_text
                .starts_with("msg-10-")
        );
        assert!(
            !retained_inbox
                .iter()
                .any(|e| e.body_text.starts_with("msg-1-"))
        );

        // 2. AgentResult bounded eviction unlinks evicted `.bin` blobs from disk!
        let tight_agent_cap = 1_200usize;
        for i in 1u64..=8 {
            let _lock = acquire_state_lock_exclusive(store.root_dir()).unwrap();
            store_agent_result_locked_with_limits(
                store.root_dir(),
                &gid,
                &sender_hex,
                &msg_id_from_u64(i),
                2_000 + i as i64,
                2_000 + i as i64,
                &[i as u8; 64],
                4,
                MAX_AGENT_RESULTS_TOTAL_BYTES,
                tight_agent_cap,
            )
            .unwrap();
        }
        let agent_index_bytes = fs::read(agent_results_index_path(&dir, &gid)).unwrap();
        assert!(
            agent_index_bytes.len() <= tight_agent_cap,
            "agent_results/index.json ({} bytes) exceeded cap {tight_agent_cap}",
            agent_index_bytes.len()
        );
        let retained_agents = list_agent_results(&store, &gid).unwrap();
        assert!(!retained_agents.is_empty() && retained_agents.len() <= 4);
        assert_eq!(
            retained_agents.last().unwrap().msg_id_hex,
            hex::encode(msg_id_from_u64(8))
        );
        // Oldest blob (1) MUST be unlinked from disk; newest blob (8) MUST exist.
        assert!(
            !agent_result_file_path(&dir, &gid, &sender_hex, &msg_id_from_u64(1))
                .unwrap()
                .exists(),
            "evicted agent_result .bin blob must be unlinked"
        );
        assert!(
            load_agent_result_bytes(&store, &gid, &sender_hex, &msg_id_from_u64(8))
                .unwrap()
                .is_some()
        );

        // 3. SealedSecret bounded eviction zero-wipes & unlinks evicted `.cbor` blobs!
        let tight_sealed_cap = 950usize;
        for i in 1u64..=8 {
            let _lock = acquire_state_lock_exclusive(store.root_dir()).unwrap();
            store_sealed_secret_locked_with_limits(
                store.root_dir(),
                &gid,
                &sender_hex,
                &msg_id_from_u64(i),
                &[i as u8; 64],
                5_000 + i as i64,
                4,
                tight_sealed_cap,
            )
            .unwrap();
        }
        let sealed_index_bytes = fs::read(sealed_secrets_index_path(&dir, &gid)).unwrap();
        assert!(
            sealed_index_bytes.len() <= tight_sealed_cap,
            "sealed_secrets/index.json ({} bytes) exceeded cap {tight_sealed_cap}",
            sealed_index_bytes.len()
        );
        let retained_sealed = list_sealed_secrets(&store, &gid).unwrap();
        assert!(!retained_sealed.is_empty() && retained_sealed.len() <= 4);
        assert_eq!(
            retained_sealed.last().unwrap().msg_id_hex,
            hex::encode(msg_id_from_u64(8))
        );
        assert!(
            !sealed_secret_file_path(&dir, &gid, &sender_hex, &msg_id_from_u64(1))
                .unwrap()
                .exists(),
            "evicted sealed secret .cbor blob must be zero-wiped and unlinked"
        );
        assert!(
            read_sealed_secret(&store, &gid, &msg_id_from_u64(8))
                .unwrap()
                .is_some()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cc10_save_door_secret_rejects_removed_pen_under_state_lock() {
        let dir = temp_store_dir("cc10-door-lock");
        let mut store = ClientStore::open(dir.clone()).unwrap();
        let kc = open_device_keychains(&dir).unwrap();
        let sk_owner = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let sk_dev = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let sk_rec = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::generate().unwrap();
        let gh = hogman_dag::EntryHash::from_bytes([0x77; 32]);
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            gh,
            "doorpen".to_owned(),
            "pens.example".to_owned(),
            sk_dev.public_key(),
            sk_owner.public_key(),
            sk_rec.public_key(),
            1,
            1,
            1,
            1,
            gh,
            url::Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let door = StoredDoorSecret {
            door_id: [0x44; POBOX_ID_LEN],
            group_id: gid,
            door_dk: vec![0xaa; 32],
            door_secret: DoorSecret::from_bytes([0xbb; POBOX_ID_LEN]),
            expires_at_unix: 9_999,
            door_open_payload_cbor: vec![1, 2, 3],
        };
        save_door_secret_for_pen(&store, &kc, &door).unwrap();
        assert!(load_door_secret(&kc, &door.door_id).unwrap().is_some());
        delete_door_secret(&store, &kc, &door.door_id).unwrap();

        // After pen removal (concurrent `hogman leave`), saving a door secret MUST fail closed
        // and leave zero orphaned keychain slot or doors index entry!
        store.remove_pen(&gid).unwrap();
        assert!(save_door_secret(&store, &kc, &door).is_err());
        assert!(save_door_secret_for_pen(&store, &kc, &door).is_err());
        assert!(load_door_secret(&kc, &door.door_id).unwrap().is_none());
        assert!(list_door_index(&store).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_result_cbor_codec_validation_and_size_bounds() {
        // 1. Valid canonical round-trip (JSON, text, binary).
        let env = AgentResultEnvelope::new(
            "ci-bot/v1.0_alpha-2",
            "application/json",
            br#"{"ok":true,"count":3}"#.to_vec(),
        )
        .unwrap();
        env.validate_for_send().unwrap();
        let cbor = env.to_canonical_cbor().unwrap();
        let decoded = AgentResultEnvelope::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(decoded, env);

        // Exact max-length boundaries: app=64 B, content_type=127 B.
        let max_app = format!("a{}", "b".repeat(63));
        assert_eq!(max_app.len(), 64);
        assert!(validate_agent_result_app(&max_app).is_ok());
        assert!(validate_agent_result_app(&format!("{max_app}x")).is_err());

        let max_mime = format!("a{}/b{}", "x".repeat(62), "y".repeat(62));
        assert_eq!(max_mime.len(), 127);
        assert!(validate_agent_result_content_type(&max_mime).is_ok());
        let over_mime = format!("a{}/b{}", "x".repeat(63), "y".repeat(62));
        assert_eq!(over_mime.len(), 128);
        assert!(validate_agent_result_content_type(&over_mime).is_err());

        // 2. Invalid app namespaces rejected fail-closed.
        for bad_app in [
            "",
            "UPPER",
            "-leading-dash",
            "/leading-slash",
            ".leading-dot",
            "_leading-underscore",
            "has space",
            "has\r\ncrlf",
            "app:colon",
            "app;semi",
        ] {
            assert!(
                validate_agent_result_app(bad_app).is_err(),
                "expected app {bad_app:?} to be rejected"
            );
        }

        // 3. Invalid MIME types rejected fail-closed (CRLF, spaces, params, uppercase, oversize).
        for bad_mime in [
            "",
            "application",
            "application/",
            "/json",
            "application/json\r\nX-Injected: 1",
            "application/json; charset=utf-8",
            "application/json ",
            " text/plain",
            "Text/Plain",
            "application/a/b",
            "-type/sub",
            "type/-sub",
        ] {
            assert!(
                validate_agent_result_content_type(bad_mime).is_err(),
                "expected MIME {bad_mime:?} to be rejected"
            );
        }
        for good_mime in [
            "application/json",
            "text/plain",
            "application/vnd.hogman.event+json",
            "application/octet-stream",
            "x-custom/a!#$&^_.+-0",
        ] {
            assert!(
                validate_agent_result_content_type(good_mime).is_ok(),
                "expected MIME {good_mime:?} to pass"
            );
        }

        // 4. Unknown CBOR map key and wrong version rejected fail-closed.
        let mut unknown_map = CborMapBuilder::new();
        unknown_map
            .insert(1, cbor_u16(1))
            .insert(2, cbor_text("bot/v1"))
            .insert(3, cbor_text("text/plain"))
            .insert(4, cbor_bytes(b"hi".as_slice()))
            .insert(99, cbor_text("unexpected"));
        let unknown_cbor = encode_canonical_value_int_keys(&unknown_map.build()).unwrap();
        assert!(AgentResultEnvelope::from_canonical_cbor(&unknown_cbor).is_err());

        let mut bad_ver_map = CborMapBuilder::new();
        bad_ver_map
            .insert(1, cbor_u16(2))
            .insert(2, cbor_text("bot/v1"))
            .insert(3, cbor_text("text/plain"))
            .insert(4, cbor_bytes(b"hi".as_slice()));
        let bad_ver_cbor = encode_canonical_value_int_keys(&bad_ver_map.build()).unwrap();
        assert!(AgentResultEnvelope::from_canonical_cbor(&bad_ver_cbor).is_err());

        // 5. > 44 KiB rejected fail-closed on encode AND decode (never truncated).
        let oversize = AgentResultEnvelope::new(
            "bot/v1",
            "application/octet-stream",
            vec![0xab; MAX_AGENT_RESULT_BYTES],
        )
        .unwrap();
        assert!(oversize.to_canonical_cbor().is_err());
        let fake_oversize_raw = vec![0u8; MAX_AGENT_RESULT_BYTES + 1];
        assert!(AgentResultEnvelope::from_canonical_cbor(&fake_oversize_raw).is_err());
    }

    #[test]
    fn agent_result_json_depth_and_poison_pill_projection_isolation() {
        fn nested_json_arrays(depth: usize) -> Vec<u8> {
            let mut buf = Vec::with_capacity(depth * 2 + 1);
            buf.extend(std::iter::repeat_n(b'[', depth));
            buf.push(b'0');
            buf.extend(std::iter::repeat_n(b']', depth));
            buf
        }

        // Depth 32 passes; depth 33 and depth 20_000 fail cleanly without stack overflow.
        let depth_32 = nested_json_arrays(MAX_AGENT_RESULT_JSON_DEPTH);
        let depth_33 = nested_json_arrays(MAX_AGENT_RESULT_JSON_DEPTH + 1);
        let depth_20k = nested_json_arrays(20_000);

        assert!(validate_json_nesting_depth(&depth_32, MAX_AGENT_RESULT_JSON_DEPTH).is_ok());
        assert!(validate_json_nesting_depth(&depth_33, MAX_AGENT_RESULT_JSON_DEPTH).is_err());
        assert!(validate_json_nesting_depth(&depth_20k, MAX_AGENT_RESULT_JSON_DEPTH).is_err());

        // Brackets inside quoted strings (with escaped quotes and escaped backslashes) do NOT count!
        let string_with_brackets =
            br#"{"msg":"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\\\"\\\\\"","ok":true}"#;
        assert!(
            validate_json_nesting_depth(string_with_brackets, MAX_AGENT_RESULT_JSON_DEPTH).is_ok()
        );

        // Projection 1: valid application/json with depth 32 -> inline body, envelope_valid=true.
        let cbor_json_32 = AgentResultEnvelope::new("bot/v1", "application/json", depth_32.clone())
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        let proj_32 = project_agent_result(&cbor_json_32);
        assert!(proj_32.envelope_valid);
        assert_eq!(proj_32.app.as_deref(), Some("bot/v1"));
        assert_eq!(proj_32.content_type.as_deref(), Some("application/json"));
        assert!(proj_32.body.is_some());
        assert!(proj_32.body_b64.is_none());

        // Projection 2: depth 33 & 20_000 poison pills -> isolated, NO panic/error, envelope_valid=false.
        for poison in [&depth_33, &depth_20k] {
            let env =
                AgentResultEnvelope::new("bot/v1", "application/json", poison.clone()).unwrap();
            assert!(env.validate_for_send().is_err());
            let cbor = env.to_canonical_cbor().unwrap();
            let proj = project_agent_result(&cbor);
            assert!(!proj.envelope_valid);
            assert!(proj.body.is_none());
            assert_eq!(
                proj.body_b64.as_deref(),
                Some(data_encoding::BASE64.encode(poison).as_str())
            );
        }

        // Projection 3: malformed JSON inside application/json -> isolated, envelope_valid=false.
        let bad_json_cbor =
            AgentResultEnvelope::new("bot/v1", "application/json", b"{not valid json".to_vec())
                .unwrap()
                .to_canonical_cbor()
                .unwrap();
        let proj_bad_json = project_agent_result(&bad_json_cbor);
        assert!(!proj_bad_json.envelope_valid);
        assert!(proj_bad_json.body.is_none());
        assert!(proj_bad_json.body_b64.is_some());

        // Projection 4: valid text/* UTF-8 -> Value::String, envelope_valid=true; invalid UTF-8 -> false.
        let text_cbor = AgentResultEnvelope::new("bot/v1", "text/plain", b"hello text".to_vec())
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        let proj_text = project_agent_result(&text_cbor);
        assert!(proj_text.envelope_valid);
        assert_eq!(
            proj_text.body,
            Some(serde_json::Value::String("hello text".to_owned()))
        );
        assert!(proj_text.body_b64.is_none());

        let bad_utf8_cbor =
            AgentResultEnvelope::new("bot/v1", "text/plain", vec![0xff, 0xfe, 0xfd])
                .unwrap()
                .to_canonical_cbor()
                .unwrap();
        let proj_bad_utf8 = project_agent_result(&bad_utf8_cbor);
        assert!(!proj_bad_utf8.envelope_valid);
        assert!(proj_bad_utf8.body.is_none());
        assert!(proj_bad_utf8.body_b64.is_some());

        // Projection 5: valid binary MIME -> body_b64, envelope_valid=true.
        let bin_bytes = vec![0x00, 0x01, 0x02, 0xff];
        let bin_cbor =
            AgentResultEnvelope::new("bot/v1", "application/octet-stream", bin_bytes.clone())
                .unwrap()
                .to_canonical_cbor()
                .unwrap();
        let proj_bin = project_agent_result(&bin_cbor);
        assert!(proj_bin.envelope_valid);
        assert!(proj_bin.body.is_none());
        assert_eq!(
            proj_bin.body_b64.as_deref(),
            Some(data_encoding::BASE64.encode(&bin_bytes).as_str())
        );

        // Projection 6: raw non-CBOR poison pill -> isolated, envelope_valid=false.
        let raw_poison = b"\xff\xfe\xfdnot-cbor-at-all";
        let proj_poison = project_agent_result(raw_poison);
        assert!(!proj_poison.envelope_valid);
        assert!(proj_poison.app.is_none());
        assert!(proj_poison.content_type.is_none());
        assert!(proj_poison.body.is_none());
        assert_eq!(
            proj_poison.body_b64.as_deref(),
            Some(data_encoding::BASE64.encode(raw_poison).as_str())
        );
    }

    #[test]
    fn agent_result_delete_sender_scoped_tombstone_ttl_byte_cap_and_filtered_query() {
        let dir = temp_store_dir("agent-hardening");
        let store = ClientStore::open(dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_a_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let sender_b_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let sender_a = sender_a_sk.public_key();
        let sender_b = sender_b_sk.public_key();
        let sender_a_hex = sender_a.to_hex();
        let sender_b_hex = sender_b.to_hex();
        let shared_msg_id = msg_id_from_u64(42);
        let now = 1_750_000_000i64;

        let cbor_alpha =
            AgentResultEnvelope::new("alpha/v1", "application/json", br#"{"n":1}"#.to_vec())
                .unwrap()
                .to_canonical_cbor()
                .unwrap();
        let cbor_beta = AgentResultEnvelope::new("beta/v1", "text/plain", b"from-b".to_vec())
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

        // 1. Store same msg_id from two different senders WITHOUT writing replay.json
        //    (simulating crash between index write and replay.json commit).
        assert!(
            store_agent_result(
                &store,
                &gid,
                &sender_a_hex,
                &shared_msg_id,
                now,
                now,
                &cbor_alpha
            )
            .unwrap()
        );
        assert!(
            store_agent_result(
                &store,
                &gid,
                &sender_b_hex,
                &shared_msg_id,
                now,
                now + 5,
                &cbor_beta
            )
            .unwrap()
        );
        let listed = list_agent_results(&store, &gid).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].app.as_deref(), Some("alpha/v1"));
        assert_eq!(listed[0].content_type.as_deref(), Some("application/json"));
        assert_eq!(
            listed[0].expires_at_unix,
            (now as u64) + AGENT_RESULT_TTL_SECS
        );
        assert_eq!(listed[1].app.as_deref(), Some("beta/v1"));

        // Sender-scoped delete of sender_a leaves sender_b untouched AND tombstones replay.json!
        assert!(delete_agent_result(&dir, &gid, &sender_a, &shared_msg_id).unwrap());
        assert!(!delete_agent_result(&dir, &gid, &sender_a, &shared_msg_id).unwrap());
        assert!(
            load_agent_result_bytes_in_dir(&dir, &gid, &sender_a_hex, &shared_msg_id)
                .unwrap()
                .is_none()
        );
        assert!(
            load_agent_result_bytes_in_dir(&dir, &gid, &sender_b_hex, &shared_msg_id)
                .unwrap()
                .is_some()
        );

        // Post-delete resurrection via record_and_store_agent_result_atomic MUST be blocked!
        let resurrected = record_and_store_agent_result_atomic(
            &store,
            &gid,
            *sender_a.as_bytes(),
            &sender_a_hex,
            &shared_msg_id,
            now,
            now + 10,
            &cbor_alpha,
        )
        .unwrap();
        assert!(
            !resurrected,
            "tombstoned deleted AgentResult MUST NOT resurrect on replay"
        );
        assert!(
            load_agent_result_bytes_in_dir(&dir, &gid, &sender_a_hex, &shared_msg_id)
                .unwrap()
                .is_none()
        );

        // 2. 7-day TTL sweep removes expired blobs (zero-wiped + unlinked) and keeps fresh ones.
        let fresh_id = msg_id_from_u64(99);
        assert!(
            store_agent_result(
                &store,
                &gid,
                &sender_b_hex,
                &fresh_id,
                now + 1000,
                now + 1000,
                &cbor_beta,
            )
            .unwrap()
        );
        // Sweep at (now + 5 + 7d) expires shared_msg_id (received at now + 5) but keeps fresh_id.
        let swept =
            sweep_expired_agent_results(&dir, &gid, ((now + 5) as u64) + AGENT_RESULT_TTL_SECS)
                .unwrap();
        assert_eq!(swept, 1);
        assert!(
            !agent_result_file_path(&dir, &gid, &sender_b_hex, &shared_msg_id)
                .unwrap()
                .exists()
        );
        assert!(
            agent_result_file_path(&dir, &gid, &sender_b_hex, &fresh_id)
                .unwrap()
                .exists()
        );

        // 3. Indexed ?app filter + cursor + limit (never reads .bin files!).
        let m1 = msg_id_from_u64(101);
        let m2 = msg_id_from_u64(102);
        let m3 = msg_id_from_u64(103);
        let m4 = msg_id_from_u64(104);
        // Insert intentionally out-of-order by received_at_unix to verify ascending sort.
        store_agent_result(
            &store,
            &gid,
            &sender_a_hex,
            &m3,
            now,
            now + 3000,
            &cbor_alpha,
        )
        .unwrap();
        store_agent_result(
            &store,
            &gid,
            &sender_a_hex,
            &m1,
            now,
            now + 2000,
            &cbor_alpha,
        )
        .unwrap();
        store_agent_result(
            &store,
            &gid,
            &sender_a_hex,
            &m2,
            now,
            now + 2500,
            &cbor_beta,
        )
        .unwrap();
        store_agent_result(
            &store,
            &gid,
            &sender_a_hex,
            &m4,
            now,
            now + 3500,
            &cbor_alpha,
        )
        .unwrap();

        // Remove beta's .bin file on disk to prove indexed ?app=alpha/v1 query NEVER touches .bin!
        let beta_path = agent_result_file_path(&dir, &gid, &sender_a_hex, &m2).unwrap();
        fs::remove_file(&beta_path).unwrap();

        let alpha_all =
            list_agent_results_filtered(&dir, &gid, Some("alpha/v1"), None, None).unwrap();
        assert_eq!(alpha_all.len(), 3);
        assert_eq!(alpha_all[0].msg_id_hex, hex::encode(m1));
        assert_eq!(alpha_all[1].msg_id_hex, hex::encode(m3));
        assert_eq!(alpha_all[2].msg_id_hex, hex::encode(m4));

        // Pagination with composite cursor survives even if cursor item is deleted afterwards!
        let cursor_m1 = alpha_all[0].cursor();
        assert!(delete_agent_result(&dir, &gid, &sender_a, &m1).unwrap());
        let page =
            list_agent_results_filtered(&dir, &gid, Some("alpha/v1"), Some(&cursor_m1), Some(1))
                .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].msg_id_hex, hex::encode(m3));

        // Bare msg_id cursor also works for existing items.
        let after_m3 =
            list_agent_results_filtered(&dir, &gid, Some("alpha/v1"), Some(&hex::encode(m3)), None)
                .unwrap();
        assert_eq!(after_m3.len(), 1);
        assert_eq!(after_m3[0].msg_id_hex, hex::encode(m4));

        // 4. Cumulative `.bin` disk byte cap + item count cap oldest-first zero-wipe eviction.
        assert_eq!(MAX_AGENT_RESULTS, 500);
        assert_eq!(MAX_AGENT_RESULTS_TOTAL_BYTES, 16 * 1024 * 1024);
        let cap_gid = GroupId::generate().unwrap();
        // 3 items * 1_000 bytes with cap 2_000 bytes -> oldest item evicted and unlinked!
        for i in 1u64..=3 {
            let _lock = acquire_state_lock_exclusive(&dir).unwrap();
            store_agent_result_locked_with_limits(
                &dir,
                &cap_gid,
                &sender_a_hex,
                &msg_id_from_u64(i),
                now + i as i64,
                now + i as i64,
                &vec![i as u8; 1_000],
                500,
                2_000,
                MAX_AGENT_RESULTS_INDEX_BYTES,
            )
            .unwrap();
        }
        let retained = list_agent_results(&store, &cap_gid).unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].msg_id_hex, hex::encode(msg_id_from_u64(2)));
        assert_eq!(retained[1].msg_id_hex, hex::encode(msg_id_from_u64(3)));
        assert!(
            !agent_result_file_path(&dir, &cap_gid, &sender_a_hex, &msg_id_from_u64(1))
                .unwrap()
                .exists(),
            "oldest .bin exceeding cumulative byte cap must be zero-wiped and unlinked"
        );
        assert!(
            agent_result_file_path(&dir, &cap_gid, &sender_a_hex, &msg_id_from_u64(3))
                .unwrap()
                .exists()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
