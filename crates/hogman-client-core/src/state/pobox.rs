//! Local PO Box persistence:
//! - Ephemeral `DoorHybridKem` keychain storage (`StoredDoorSecret`) + secret-free
//!   `pobox_doors.json` index for deterministic startup expiry sweeping (`L7`).
//! - Persisted 8-day anti-replay cache (`S1`, `L5`) with bounded per-sender and per-pen caps
//!   and monotonic `min_accepted_sent_at` eviction watermarks.
//! - Generic [`BoundedJsonStore`] helper for locked, count- and byte-bounded `0600` JSON files.
//! - Unified [`PoboxEnvelopeStore`] storing indexed `EnvelopeMeta` (`envelopes/index.json`) +
//!   sender-scoped raw payload files (`<sender_pubkey_hex>_<msg_id_hex>.bin`, `0600`), single
//!   7-day TTL sweep, single zero-wipe delete + replay tombstone, single `<ts>:<sender>:<msg_id>`
//!   cursor, and thin `SentEnvelopeMeta` ring (`sent_envelopes.json`) for local sent DM echo.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, decode_canonical_value_int_keys,
    encode_canonical_value_int_keys, expect_bytes, expect_fixed_bytes, expect_i64,
    zeroize_cbor_value,
};
use hogman_dag::pobox::{
    DoorSecret, MAX_DIRECT_ENVELOPE_BYTES, MAX_SHOUT_ENVELOPE_BYTES, POBOX_APP_DM,
    POBOX_APP_SHOUT, POBOX_CLOCK_SKEW_SECS, POBOX_ID_LEN, validate_app_namespace,
};
use hogman_dag::{Ed25519PublicKey, GROUP_ID_LEN, GroupId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CliError, Result};

use super::fs_security::{
    acquire_state_lock_exclusive, acquire_state_lock_shared, atomic_write_private,
    ensure_private_dir, read_private_file_bounded_readonly,
    tighten_existing_private_subdir_best_effort, verify_existing_owner_dir_nofollow,
    wipe_and_remove_private_file,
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

/// Maximum number of locally persisted PO Box envelopes retained per pen (strictly below
/// `pen_wipe`'s `MAX_WIPE_ENTRIES` traversal budget).
pub const MAX_ENVELOPE_ENTRIES: usize = 2_000;

/// Maximum cumulative disk size (16 MiB) of locally persisted envelope `.bin` payloads per pen.
pub const MAX_ENVELOPE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized byte size of `envelopes/index.json` (8 MiB).
pub const MAX_ENVELOPE_INDEX_BYTES: usize = 8 * 1024 * 1024;

/// Local TTL (7 days) for persisted PO Box envelopes before sweeping.
pub const ENVELOPE_TTL_SECS: u64 = 7 * 86_400;

/// Maximum number of locally persisted sent DM echo entries retained per pen.
pub const MAX_SENT_ENVELOPE_ENTRIES: usize = 500;

const MAX_SENT_ENVELOPES_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LEGACY_INBOX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_LEGACY_SENT_DMS_FILE_BYTES: usize = 4 * 1024 * 1024;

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
/// [`HotKeySlot::DoorHybridKem`] (`ThisDeviceOnlyNonSynchronizable` / `0600`).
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

/// Stores `secret` in [`HotKeySlot::DoorHybridKem`] and records only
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
pub fn save_door_secret_for_pen(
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

    pub fn check_and_record_with_limits(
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
    /// when deleting a local envelope. Returns `Ok(true)` if the cache was modified.
    pub fn ensure_tombstone(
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

    pub fn ensure_tombstone_with_limits(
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
// 3. Generic BoundedJsonStore<T, M> (locked read/write + ring eviction + 0600)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundedJsonFile<T, M> {
    version: u16,
    #[serde(default)]
    meta: M,
    items: Vec<T>,
}

#[derive(Serialize)]
struct BorrowedBoundedJsonFile<'a, T, M> {
    version: u16,
    meta: &'a M,
    items: &'a [T],
}

/// Generic locked, count- and byte-bounded `0600` JSON store with oldest-first ring eviction.
#[derive(Debug, Clone)]
pub struct BoundedJsonStore<T, M = ()> {
    lock_root: PathBuf,
    path: PathBuf,
    max_entries: usize,
    max_bytes: usize,
    _marker: PhantomData<(T, M)>,
}

impl<T, M> BoundedJsonStore<T, M>
where
    T: Serialize + DeserializeOwned,
    M: Default + Serialize + DeserializeOwned,
{
    pub fn new(
        lock_root: impl Into<PathBuf>,
        path: impl Into<PathBuf>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            lock_root: lock_root.into(),
            path: path.into(),
            max_entries,
            max_bytes,
            _marker: PhantomData,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read_locked(&self) -> Result<(Vec<T>, M)> {
        let Some(bytes) = read_private_file_bounded_readonly(&self.path, self.max_bytes)? else {
            return Ok((Vec::new(), M::default()));
        };
        let parsed: BoundedJsonFile<T, M> = serde_json::from_slice(&bytes).map_err(|err| {
            CliError::Config(format!("corrupt JSON store '{}': {err}", self.path.display()))
        })?;
        Ok((parsed.items, parsed.meta))
    }

    pub fn read(&self) -> Result<(Vec<T>, M)> {
        let _lock = acquire_state_lock_shared(&self.lock_root)?;
        self.read_locked()
    }

    /// Enforces `max_entries` and `max_bytes` (draining oldest items from the front), writes
    /// atomically (`0600`), and returns all evicted items so callers can wipe associated blobs.
    pub fn write_locked(&self, items: &mut Vec<T>, meta: &M) -> Result<Vec<T>> {
        let mut evicted = Vec::new();
        if items.len() > self.max_entries {
            let excess = items.len() - self.max_entries;
            evicted.extend(items.drain(0..excess));
        }

        let serialize_slice = |slice: &[T]| -> Result<Vec<u8>> {
            serde_json::to_vec_pretty(&BorrowedBoundedJsonFile {
                version: 1,
                meta,
                items: slice,
            })
            .map_err(|err| {
                CliError::Config(format!(
                    "failed serializing JSON store '{}': {err}",
                    self.path.display()
                ))
            })
        };

        let mut bytes = serialize_slice(items)?;
        if bytes.len() > self.max_bytes {
            let mut lo = 1usize;
            let mut hi = items.len();
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let probe = serialize_slice(&items[mid..])?;
                if probe.len() <= self.max_bytes {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            evicted.extend(items.drain(0..lo));
            bytes = serialize_slice(items)?;
            if bytes.len() > self.max_bytes {
                return Err(CliError::Config(format!(
                    "JSON store '{}' ({} bytes) exceeds maximum {}-byte limit",
                    self.path.display(),
                    bytes.len(),
                    self.max_bytes
                )));
            }
        }
        atomic_write_private(&self.path, &bytes)?;
        Ok(evicted)
    }

    pub fn mutate<R>(&self, f: impl FnOnce(&mut Vec<T>, &mut M) -> Result<R>) -> Result<(R, Vec<T>)> {
        let _lock = acquire_state_lock_exclusive(&self.lock_root)?;
        let (mut items, mut meta) = self.read_locked()?;
        let out = f(&mut items, &mut meta)?;
        let evicted = self.write_locked(&mut items, &meta)?;
        Ok((out, evicted))
    }
}

// ---------------------------------------------------------------------------
// 4. Unified PoboxEnvelopeStore + SentEnvelopeMeta ring
// ---------------------------------------------------------------------------

/// Delivery lane for a locally stored PO Box envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeLane {
    Direct,
    Shout,
}

/// Indexed metadata for one locally persisted E2EE PO Box envelope (`envelopes/index.json`).
///
/// Raw payload bytes live in `<state_dir>/pobox/<gid>/envelopes/<sender>_<msg_id>.bin` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeMeta {
    pub lane: EnvelopeLane,
    pub app: String,
    pub sender_pubkey_hex: String,
    pub msg_id_hex: String,
    pub sent_at_unix: i64,
    pub received_at_unix: i64,
    pub expires_at_unix: u64,
    pub byte_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shout_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
}

impl EnvelopeMeta {
    /// Deterministic monotonic cursor `<received_at_unix>:<sender_pubkey_hex>:<msg_id_hex>`
    /// stable even when earlier entries are deleted or evicted.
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
            (self.received_at_unix.max(0) as u64).saturating_add(ENVELOPE_TTL_SECS)
        }
    }
}

/// Monotonic cursors persisted alongside `EnvelopeMeta` inside `envelopes/index.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeStoreCursors {
    #[serde(default)]
    pub shout_cursor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_direct_poll_unix: Option<i64>,
}

/// Verified PO Box envelope queued for atomic replay check + payload/index persistence.
#[derive(Debug, Clone)]
pub struct PendingEnvelope {
    pub lane: EnvelopeLane,
    pub app: String,
    pub sender_pk: [u8; 32],
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sent_at_unix: i64,
    pub shout_seq: Option<u64>,
    pub pinned: bool,
    pub payload: Vec<u8>,
}

/// Outcome of [`PoboxEnvelopeStore::record_and_store_batch_atomic`].
#[derive(Debug, Clone, Default)]
pub struct EnvelopeBatchCommitOutcome {
    pub accepted_count: usize,
    pub duplicate_count: usize,
    pub shout_cursor: u64,
    pub committed: Vec<EnvelopeMeta>,
}

/// Summary of a one-time legacy `v0.2.14` PO Box file migration (`inbox.json` / `sent_dms.json`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LegacyPoboxMigrationOutcome {
    pub inbox_migrated: usize,
    pub inbox_skipped_expired: usize,
    pub inbox_skipped_duplicate: usize,
    pub sent_migrated: usize,
    pub sent_skipped_duplicate: usize,
    pub inbox_wiped: bool,
    pub sent_wiped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LegacyV1InboxKind {
    DirectText,
    Shout,
    PinnedShout,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyV1InboxEntry {
    kind: LegacyV1InboxKind,
    sender_pubkey_hex: String,
    msg_id_hex: String,
    sent_at_unix: i64,
    received_at_unix: i64,
    #[serde(default)]
    shout_seq: Option<u64>,
    body_text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyV1InboxFile {
    version: u16,
    #[serde(default)]
    shout_cursor: u64,
    #[serde(default)]
    last_direct_poll_unix: Option<i64>,
    entries: Vec<LegacyV1InboxEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyV1SentDmEntry {
    msg_id_hex: String,
    recipient: String,
    sent_at_unix: i64,
    body_text: String,
    delivered_devices: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyV1SentDmsFile {
    version: u16,
    entries: Vec<LegacyV1SentDmEntry>,
}

fn path_exists_lstat(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CliError::Io(err)),
    }
}

fn legacy_file_validation_err(path: &Path, reason: impl fmt::Display) -> CliError {
    CliError::Config(format!(
        "legacy PO Box file '{}' failed validation ({reason}); move it aside to stop seeing this warning — its messages were not migrated",
        path.display()
    ))
}

/// Local echo entry for a Direct Message sent from this device (`sent_envelopes.json`, `0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentEnvelopeMeta {
    pub msg_id_hex: String,
    pub app: String,
    pub recipient: String,
    pub sent_at_unix: i64,
    pub body_text: String,
    pub delivered_devices: usize,
}

/// Parsed cursor accepted by [`PoboxEnvelopeStore::list_filtered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedEnvelopeCursor {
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
    ShoutSeq(u64),
}

/// Single unified cursor parser supporting `<ts>:<sender>:<msg_id>`, `<sender>:<msg_id>`,
/// `<msg_id>`, and (when `allow_shout_seq == true`) numeric `<shout_seq>`.
pub fn parse_envelope_cursor(raw: &str, allow_shout_seq: bool) -> Result<ParsedEnvelopeCursor> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Config("since cursor must not be empty".to_owned()));
    }
    if allow_shout_seq && trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(seq) = trimmed.parse::<u64>()
    {
        return Ok(ParsedEnvelopeCursor::ShoutSeq(seq));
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
            Ok(ParsedEnvelopeCursor::Composite {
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
            Ok(ParsedEnvelopeCursor::SenderMsg {
                sender_pubkey_hex: (*sender).to_owned(),
                msg_id_hex: (*msg).to_owned(),
            })
        }
        [msg] => {
            if !is_lower_hex_of_len(msg, POBOX_ID_LEN * 2) {
                return Err(CliError::Config(
                    "invalid since cursor: expected 32-hex msg_id, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
                        .to_owned(),
                ));
            }
            Ok(ParsedEnvelopeCursor::MsgId((*msg).to_owned()))
        }
        _ => Err(CliError::Config(
            "invalid since cursor syntax: expected <msg_id>, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
                .to_owned(),
        )),
    }
}

fn sort_envelopes_ascending(items: &mut [EnvelopeMeta]) {
    items.sort_by(|a, b| {
        a.received_at_unix
            .cmp(&b.received_at_unix)
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });
}

fn sort_shouts_ascending(items: &mut [EnvelopeMeta]) {
    items.sort_by(|a, b| {
        a.shout_seq
            .cmp(&b.shout_seq)
            .then_with(|| a.received_at_unix.cmp(&b.received_at_unix))
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });
}

/// Unified per-pen PO Box envelope store (`envelopes/index.json` + `<sender>_<msg_id>.bin` +
/// `sent_envelopes.json`).
#[derive(Debug, Clone)]
pub struct PoboxEnvelopeStore {
    state_dir: PathBuf,
    group_id: GroupId,
    max_entries: usize,
    max_total_bin_bytes: usize,
    max_index_bytes: usize,
}

impl PoboxEnvelopeStore {
    pub fn new(state_dir: impl Into<PathBuf>, group_id: GroupId) -> Self {
        Self {
            state_dir: state_dir.into(),
            group_id,
            max_entries: MAX_ENVELOPE_ENTRIES,
            max_total_bin_bytes: MAX_ENVELOPE_TOTAL_BYTES,
            max_index_bytes: MAX_ENVELOPE_INDEX_BYTES,
        }
    }

    pub fn for_store(store: &ClientStore, group_id: GroupId) -> Self {
        Self::new(store.root_dir().to_path_buf(), group_id)
    }

    #[cfg(test)]
    fn with_limits(
        state_dir: impl Into<PathBuf>,
        group_id: GroupId,
        max_entries: usize,
        max_total_bin_bytes: usize,
        max_index_bytes: usize,
    ) -> Self {
        Self {
            state_dir: state_dir.into(),
            group_id,
            max_entries,
            max_total_bin_bytes,
            max_index_bytes,
        }
    }

    fn envelopes_dir(&self) -> PathBuf {
        pen_pobox_dir(&self.state_dir, &self.group_id).join("envelopes")
    }

    fn index_store(&self) -> BoundedJsonStore<EnvelopeMeta, EnvelopeStoreCursors> {
        BoundedJsonStore::new(
            self.state_dir.clone(),
            self.envelopes_dir().join("index.json"),
            self.max_entries,
            self.max_index_bytes,
        )
    }

    fn sent_store(&self) -> BoundedJsonStore<SentEnvelopeMeta> {
        BoundedJsonStore::new(
            self.state_dir.clone(),
            pen_pobox_dir(&self.state_dir, &self.group_id).join("sent_envelopes.json"),
            MAX_SENT_ENVELOPE_ENTRIES,
            MAX_SENT_ENVELOPES_FILE_BYTES,
        )
    }

    fn payload_path(
        &self,
        sender_pubkey_hex: &str,
        msg_id: &[u8; POBOX_ID_LEN],
    ) -> Result<PathBuf> {
        validate_sender_pubkey_hex(sender_pubkey_hex)?;
        Ok(self
            .envelopes_dir()
            .join(format!("{sender_pubkey_hex}_{}.bin", hex::encode(msg_id))))
    }

    fn wipe_evicted_blobs(&self, evicted: &[EnvelopeMeta]) {
        for ev in evicted {
            if let Ok(msg_id) = decode_lower_hex_fixed::<POBOX_ID_LEN>(&ev.msg_id_hex, "msg_id")
                && let Ok(path) = self.payload_path(&ev.sender_pubkey_hex, &msg_id)
            {
                let _ = wipe_and_remove_private_file(&path);
            }
        }
    }

    fn write_index_bounded_locked(
        &self,
        items: &mut Vec<EnvelopeMeta>,
        meta: &EnvelopeStoreCursors,
    ) -> Result<Vec<EnvelopeMeta>> {
        sort_envelopes_ascending(items);
        let mut evicted = Vec::new();
        let mut total_bin_bytes: usize = items
            .iter()
            .fold(0usize, |acc, item| acc.saturating_add(item.byte_len));
        while total_bin_bytes > self.max_total_bin_bytes && !items.is_empty() {
            let oldest = items.remove(0);
            total_bin_bytes = total_bin_bytes.saturating_sub(oldest.byte_len);
            evicted.push(oldest);
        }
        evicted.extend(self.index_store().write_locked(items, meta)?);
        Ok(evicted)
    }

    fn validate_pending(pending: &PendingEnvelope) -> Result<()> {
        validate_app_namespace(&pending.app)?;
        let max_len = match pending.lane {
            EnvelopeLane::Direct => MAX_DIRECT_ENVELOPE_BYTES,
            EnvelopeLane::Shout => MAX_SHOUT_ENVELOPE_BYTES,
        };
        if pending.payload.len() > max_len {
            return Err(CliError::Config(format!(
                "PO Box {:?} envelope payload ({} bytes) exceeds maximum {max_len} bytes",
                pending.lane,
                pending.payload.len()
            )));
        }
        Ok(())
    }

    /// Under ONE exclusive `.state.lock`, reloads authoritative `replay.json`, checks
    /// `check_and_record` for every envelope in `envelopes`, writes accepted `.bin` payload files
    /// and bounded `envelopes/index.json` (plus optional monotonic `shout_cursor`) STRICTLY BEFORE
    /// writing `replay.json`, and zero-wipes any evicted `.bin` files.
    pub fn record_and_store_batch_atomic(
        &self,
        envelopes: &[PendingEnvelope],
        now_unix: i64,
        advance_shout_cursor_to: Option<u64>,
    ) -> Result<EnvelopeBatchCommitOutcome> {
        for env in envelopes {
            Self::validate_pending(env)?;
        }

        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let rp_path = replay_path(&self.state_dir, &self.group_id);

        let mut accepted: Vec<&PendingEnvelope> = Vec::with_capacity(envelopes.len());
        let mut duplicate_count = 0usize;
        let mut cache_opt = None;

        if !envelopes.is_empty() {
            let mut cache = PoboxReplayCache::load_from_path(&rp_path)?;
            for env in envelopes {
                if cache.check_and_record(env.sender_pk, env.msg_id, env.sent_at_unix, now_unix)? {
                    accepted.push(env);
                } else {
                    duplicate_count += 1;
                }
            }
            cache_opt = Some(cache);
        }

        let (mut items, mut cursors) = self.index_store().read_locked()?;
        let mut committed = Vec::with_capacity(accepted.len());
        let mut written_paths = Vec::with_capacity(accepted.len());
        let expires_at_unix = (now_unix.max(0) as u64).saturating_add(ENVELOPE_TTL_SECS);

        if !accepted.is_empty() {
            ensure_private_dir(&self.envelopes_dir())?;
        }
        for env in accepted {
            let sender_pubkey_hex = hex::encode(env.sender_pk);
            let msg_id_hex = hex::encode(env.msg_id);
            if items
                .iter()
                .any(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
            {
                continue;
            }
            let path = self.payload_path(&sender_pubkey_hex, &env.msg_id)?;
            atomic_write_private(&path, &env.payload)?;
            written_paths.push((sender_pubkey_hex.clone(), msg_id_hex.clone(), path));
            let meta = EnvelopeMeta {
                lane: env.lane,
                app: env.app.clone(),
                sender_pubkey_hex,
                msg_id_hex,
                sent_at_unix: env.sent_at_unix,
                received_at_unix: now_unix,
                expires_at_unix,
                byte_len: env.payload.len(),
                shout_seq: env.shout_seq,
                pinned: env.pinned,
            };
            items.push(meta.clone());
            committed.push(meta);
        }

        let mut cursor_changed = false;
        if let Some(new_after_seq) = advance_shout_cursor_to
            && new_after_seq > cursors.shout_cursor
        {
            cursors.shout_cursor = new_after_seq;
            cursor_changed = true;
        }

        if !committed.is_empty() || cursor_changed {
            let evicted = self.write_index_bounded_locked(&mut items, &cursors)?;
            self.wipe_evicted_blobs(&evicted);
            // If any newly written payload could not fit within the configured caps, ensure its
            // blob is cleaned up and fail closed.
            for (s_hex, m_hex, path) in &written_paths {
                if !items
                    .iter()
                    .any(|e| e.sender_pubkey_hex == *s_hex && e.msg_id_hex == *m_hex)
                {
                    let _ = wipe_and_remove_private_file(path);
                }
            }
            committed.retain(|c| {
                items.iter().any(|e| {
                    e.sender_pubkey_hex == c.sender_pubkey_hex && e.msg_id_hex == c.msg_id_hex
                })
            });
        }

        if !committed.is_empty()
            && let Some(cache) = cache_opt
        {
            cache.save_to_path(&rp_path)?;
        }

        Ok(EnvelopeBatchCommitOutcome {
            accepted_count: committed.len(),
            duplicate_count,
            shout_cursor: cursors.shout_cursor,
            committed,
        })
    }

    /// Stores a single envelope directly into `envelopes/` without writing `replay.json`
    /// (deduplicated by `(sender_pubkey_hex, msg_id_hex)`).
    pub fn store_untracked(&self, env: &PendingEnvelope, received_at_unix: i64) -> Result<bool> {
        Self::validate_pending(env)?;
        let sender_pubkey_hex = hex::encode(env.sender_pk);
        let msg_id_hex = hex::encode(env.msg_id);
        let path = self.payload_path(&sender_pubkey_hex, &env.msg_id)?;

        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let (mut items, cursors) = self.index_store().read_locked()?;
        if items
            .iter()
            .any(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
        {
            return Ok(false);
        }
        ensure_private_dir(&self.envelopes_dir())?;
        atomic_write_private(&path, &env.payload)?;
        let expires_at_unix = (received_at_unix.max(0) as u64).saturating_add(ENVELOPE_TTL_SECS);
        items.push(EnvelopeMeta {
            lane: env.lane,
            app: env.app.clone(),
            sender_pubkey_hex: sender_pubkey_hex.clone(),
            msg_id_hex: msg_id_hex.clone(),
            sent_at_unix: env.sent_at_unix,
            received_at_unix,
            expires_at_unix,
            byte_len: env.payload.len(),
            shout_seq: env.shout_seq,
            pinned: env.pinned,
        });
        let evicted = self.write_index_bounded_locked(&mut items, &cursors)?;
        if !items
            .iter()
            .any(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
        {
            let _ = wipe_and_remove_private_file(&path);
            self.wipe_evicted_blobs(&evicted);
            return Err(CliError::Config(format!(
                "PO Box envelope store cannot fit entry within limits (max_total_bin_bytes={}, max_index_bytes={})",
                self.max_total_bin_bytes, self.max_index_bytes
            )));
        }
        self.wipe_evicted_blobs(&evicted);
        Ok(true)
    }

    /// Lists all indexed [`EnvelopeMeta`] entries sorted ascending by
    /// `(received_at_unix, sender_pubkey_hex, msg_id_hex)` without reading any `.bin` files.
    pub fn list(&self) -> Result<Vec<EnvelopeMeta>> {
        let (mut items, _) = self.index_store().read()?;
        sort_envelopes_ascending(&mut items);
        Ok(items)
    }

    /// Queries indexed [`EnvelopeMeta`] entries strictly from `envelopes/index.json` without
    /// reading any `.bin` files from disk.
    pub fn list_filtered(
        &self,
        lane_filter: Option<EnvelopeLane>,
        app_filter: Option<&str>,
        since_cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<EnvelopeMeta>> {
        if let Some(app) = app_filter {
            validate_app_namespace(app)?;
        }
        let allow_shout_seq = lane_filter == Some(EnvelopeLane::Shout);
        let parsed_cursor = since_cursor
            .map(|raw| parse_envelope_cursor(raw, allow_shout_seq))
            .transpose()?;

        let (mut items, _) = self.index_store().read()?;
        if let Some(lane) = lane_filter {
            items.retain(|item| item.lane == lane);
        }
        if allow_shout_seq {
            sort_shouts_ascending(&mut items);
        } else {
            sort_envelopes_ascending(&mut items);
        }

        let after_cursor: Vec<EnvelopeMeta> = match parsed_cursor {
            None => items,
            Some(ParsedEnvelopeCursor::ShoutSeq(seq)) => items
                .into_iter()
                .filter(|item| item.shout_seq.unwrap_or(0) > seq)
                .collect(),
            Some(ParsedEnvelopeCursor::Composite {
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
            Some(ParsedEnvelopeCursor::SenderMsg {
                sender_pubkey_hex,
                msg_id_hex,
            }) => {
                if let Some(pos) = items.iter().position(|item| {
                    item.sender_pubkey_hex == sender_pubkey_hex && item.msg_id_hex == msg_id_hex
                }) {
                    items.into_iter().skip(pos + 1).collect()
                } else {
                    return Err(CliError::Config(format!(
                        "since cursor '{sender_pubkey_hex}:{msg_id_hex}' not found in local envelopes"
                    )));
                }
            }
            Some(ParsedEnvelopeCursor::MsgId(msg_id_hex)) => {
                if let Some(pos) = items.iter().rposition(|item| item.msg_id_hex == msg_id_hex) {
                    items.into_iter().skip(pos + 1).collect()
                } else {
                    return Err(CliError::Config(format!(
                        "since cursor '{msg_id_hex}' not found in local envelopes"
                    )));
                }
            }
        };

        let mut filtered: Vec<EnvelopeMeta> = match app_filter {
            Some(app) => after_cursor
                .into_iter()
                .filter(|item| item.app == app)
                .collect(),
            None => after_cursor,
        };
        if let Some(max_items) = limit {
            filtered.truncate(max_items);
        }
        Ok(filtered)
    }

    /// Loads raw payload bytes from its sender-scoped private `0600` `.bin` file.
    pub fn load_payload(
        &self,
        sender_pubkey_hex: &str,
        msg_id: &[u8; POBOX_ID_LEN],
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.payload_path(sender_pubkey_hex, msg_id)?;
        let _lock = acquire_state_lock_shared(&self.state_dir)?;
        read_private_file_bounded_readonly(&path, MAX_DIRECT_ENVELOPE_BYTES)
    }

    /// Zero-wipes and deletes all expired envelope `.bin` payloads (`expires_at_unix <= now_unix`)
    /// and updates `envelopes/index.json` atomically under exclusive `.state.lock`.
    pub fn sweep_expired(&self, now_unix: u64) -> Result<usize> {
        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let (items, cursors) = self.index_store().read_locked()?;
        if items.is_empty() {
            return Ok(0);
        }
        let mut kept = Vec::with_capacity(items.len());
        let mut swept = 0usize;
        for entry in items {
            if entry.effective_expires_at_unix() <= now_unix {
                let msg_id = decode_lower_hex_fixed::<POBOX_ID_LEN>(&entry.msg_id_hex, "msg_id")?;
                let path = self.payload_path(&entry.sender_pubkey_hex, &msg_id)?;
                wipe_and_remove_private_file(&path)?;
                swept += 1;
            } else {
                kept.push(entry);
            }
        }
        if swept > 0 {
            let evicted = self.write_index_bounded_locked(&mut kept, &cursors)?;
            self.wipe_evicted_blobs(&evicted);
        }
        Ok(swept)
    }

    /// Sender-scoped deletion of one local PO Box envelope: under exclusive `.state.lock`,
    /// zero-wipes & removes `<sender_hex>_<msg_id_hex>.bin`, removes the matching index entry,
    /// and ensures `(sender_peer_id, msg_id)` is tombstoned in `replay.json` if absent (closing
    /// the crash-between-index-and-replay resurrection window).
    pub fn delete(
        &self,
        sender_peer_id: &Ed25519PublicKey,
        msg_id: &[u8; POBOX_ID_LEN],
    ) -> Result<bool> {
        let sender_pubkey_hex = sender_peer_id.to_hex();
        let sender_pk_bytes = *sender_peer_id.as_bytes();
        let msg_id_hex = hex::encode(msg_id);
        let path = self.payload_path(&sender_pubkey_hex, msg_id)?;

        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let file_existed = match path.symlink_metadata() {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(CliError::Io(err)),
        };
        if file_existed {
            wipe_and_remove_private_file(&path)?;
        }

        let (mut items, cursors) = self.index_store().read_locked()?;
        let mut removed_meta: Option<EnvelopeMeta> = None;
        if let Some(pos) = items
            .iter()
            .position(|e| e.sender_pubkey_hex == sender_pubkey_hex && e.msg_id_hex == msg_id_hex)
        {
            removed_meta = Some(items.remove(pos));
            let evicted = self.write_index_bounded_locked(&mut items, &cursors)?;
            self.wipe_evicted_blobs(&evicted);
        }

        let existed = file_existed || removed_meta.is_some();
        if existed {
            let tombstone_ts = removed_meta
                .as_ref()
                .map(|m| m.sent_at_unix)
                .unwrap_or_else(crate::unix_now_secs);
            let rp_path = replay_path(&self.state_dir, &self.group_id);
            let mut cache = PoboxReplayCache::load_from_path(&rp_path)?;
            if cache.ensure_tombstone(sender_pk_bytes, *msg_id, tombstone_ts)? {
                cache.save_to_path(&rp_path)?;
            }
        }
        Ok(existed)
    }

    /// Reads the persisted monotonic `#pen` shout `after_seq` cursor.
    pub fn shout_cursor(&self) -> Result<u64> {
        Ok(self.index_store().read()?.1.shout_cursor)
    }

    /// Monotonically advances the persisted `#pen` shout `after_seq` cursor.
    pub fn advance_shout_cursor(&self, new_after_seq: u64) -> Result<u64> {
        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let (mut items, mut cursors) = self.index_store().read_locked()?;
        if new_after_seq > cursors.shout_cursor {
            cursors.shout_cursor = new_after_seq;
            let evicted = self.write_index_bounded_locked(&mut items, &cursors)?;
            self.wipe_evicted_blobs(&evicted);
        }
        Ok(cursors.shout_cursor)
    }

    /// Reads the persisted last successful direct PO Box inbox poll timestamp (Unix seconds).
    pub fn last_direct_poll_unix(&self) -> Result<Option<i64>> {
        Ok(self.index_store().read()?.1.last_direct_poll_unix)
    }

    /// Atomically persists the monotonic last successful direct PO Box inbox poll timestamp.
    pub fn record_last_direct_poll_unix(&self, now_unix: i64) -> Result<i64> {
        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let index = self.index_store();
        let (mut items, mut cursors) = index.read_locked()?;
        let next = cursors
            .last_direct_poll_unix
            .map_or(now_unix, |prev| prev.max(now_unix));
        if cursors.last_direct_poll_unix != Some(next) || !index.path().exists() {
            cursors.last_direct_poll_unix = Some(next);
            let evicted = self.write_index_bounded_locked(&mut items, &cursors)?;
            self.wipe_evicted_blobs(&evicted);
        }
        Ok(next)
    }

    /// Appends one local sent DM echo record (`sent_envelopes.json`, `0600`), deduplicated by
    /// `msg_id_hex` and bounded to [`MAX_SENT_ENVELOPE_ENTRIES`].
    pub fn append_sent(&self, entry: SentEnvelopeMeta) -> Result<()> {
        if !is_lower_hex_of_len(&entry.msg_id_hex, POBOX_ID_LEN * 2) {
            return Err(CliError::Config(
                "sent envelope msg_id_hex must be 32 lowercase hex chars".to_owned(),
            ));
        }
        validate_app_namespace(&entry.app)?;
        if entry.recipient.trim().is_empty() {
            return Err(CliError::Config(
                "sent envelope recipient must not be empty".to_owned(),
            ));
        }
        ensure_private_dir(&pen_pobox_dir(&self.state_dir, &self.group_id))?;
        let _ = self.sent_store().mutate(|entries, _| {
            if !entries.iter().any(|e| e.msg_id_hex == entry.msg_id_hex) {
                entries.push(entry);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Lists all locally persisted sent DM echo entries for `group_id`.
    pub fn list_sent(&self) -> Result<Vec<SentEnvelopeMeta>> {
        Ok(self.sent_store().read()?.0)
    }

    /// One-time, strictly fail-closed migration of legacy `v0.2.14` PO Box files
    /// (`pobox/<gid>/inbox.json` and `pobox/<gid>/sent_dms.json`) into the unified
    /// `envelopes/index.json` + `envelopes/<sender>_<msg_id>.bin` and `sent_envelopes.json`
    /// stores.
    ///
    /// - Fast path: if neither legacy file exists (`symlink_metadata` returns `NotFound`),
    ///   returns immediately with zero lock or disk overhead.
    /// - Never skips when `envelopes/index.json` or `sent_envelopes.json` already exists:
    ///   merges deduplicated entries cleanly so hosts upgrading `0.2.14 -> 0.2.15/0.2.16 -> 0.2.17`
    ///   recover legacy messages without overwriting newer envelopes.
    /// - Clamps migrated entry expiry timestamps to
    ///   `now_unix.saturating_add(POBOX_CLOCK_SKEW_SECS) + ENVELOPE_TTL_SECS` so far-future
    ///   `received_at_unix` values cannot keep decrypted plaintext on disk indefinitely.
    /// - Validates each legacy file independently and fails closed per file on symlinks, bad
    ///   permissions, foreign owner, oversized files, corrupt JSON, unknown fields, unsupported
    ///   version (`!= 1`), invalid hex IDs, or oversized payloads, leaving any failing legacy file
    ///   untouched on disk while still migrating the other valid legacy file if present.
    /// - Error messages name the exact failing file path and actionable move-aside guidance.
    /// - Commits the new `0600` store atomically FIRST, and ONLY THEN zero-wipes and deletes the
    ///   legacy file via [`wipe_and_remove_private_file`] so decrypted message bodies never
    ///   outlive the 7-day TTL sweep or explicit `hogman inbox delete`.
    pub fn migrate_legacy_v1_files_if_present(
        &self,
        now_unix: i64,
    ) -> Result<LegacyPoboxMigrationOutcome> {
        let (outcome, errors) = self.migrate_legacy_v1_files_detailed(now_unix)?;
        match errors.len() {
            0 => Ok(outcome),
            1 => Err(errors.into_iter().next().expect("checked len == 1")),
            _ => Err(CliError::Config(
                errors
                    .into_iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; "),
            )),
        }
    }

    /// Non-blocking wrapper around [`Self::migrate_legacy_v1_files_if_present`] for live sync,
    /// daemon startup, and CLI inbox reads.
    ///
    /// Migrates whichever legacy `v0.2.14` files (`inbox.json`, `sent_dms.json`) pass validation,
    /// leaves any corrupt or unreadable legacy file untouched on disk (fail-closed per file), and
    /// returns any actionable path-scoped warning strings instead of aborting the caller.
    pub fn migrate_legacy_v1_files_best_effort(
        &self,
        now_unix: i64,
    ) -> (LegacyPoboxMigrationOutcome, Vec<String>) {
        match self.migrate_legacy_v1_files_detailed(now_unix) {
            Ok((outcome, errors)) => (
                outcome,
                errors.into_iter().map(|e| e.to_string()).collect(),
            ),
            Err(err) => (LegacyPoboxMigrationOutcome::default(), vec![err.to_string()]),
        }
    }

    fn migrate_legacy_v1_files_detailed(
        &self,
        now_unix: i64,
    ) -> Result<(LegacyPoboxMigrationOutcome, Vec<CliError>)> {
        tighten_existing_private_subdir_best_effort(&self.state_dir.join("pobox"));

        let pobox_dir = pen_pobox_dir(&self.state_dir, &self.group_id);
        let legacy_inbox_path = pobox_dir.join("inbox.json");
        let legacy_sent_path = pobox_dir.join("sent_dms.json");

        // Zero-lock fast path when neither legacy file exists.
        if !path_exists_lstat(&legacy_inbox_path)? && !path_exists_lstat(&legacy_sent_path)? {
            return Ok((LegacyPoboxMigrationOutcome::default(), Vec::new()));
        }

        let _lock = acquire_state_lock_exclusive(&self.state_dir)?;
        let has_inbox = path_exists_lstat(&legacy_inbox_path)?;
        let has_sent = path_exists_lstat(&legacy_sent_path)?;
        if !has_inbox && !has_sent {
            return Ok((LegacyPoboxMigrationOutcome::default(), Vec::new()));
        }

        verify_existing_owner_dir_nofollow(&self.state_dir.join("pobox"))?;
        verify_existing_owner_dir_nofollow(&pobox_dir)?;

        let mut outcome = LegacyPoboxMigrationOutcome::default();
        let mut errors = Vec::new();

        if has_inbox
            && let Err(err) =
                self.migrate_legacy_inbox_locked(&legacy_inbox_path, now_unix, &mut outcome)
        {
            errors.push(err);
        }
        if has_sent
            && let Err(err) =
                self.migrate_legacy_sent_dms_locked(&legacy_sent_path, &pobox_dir, &mut outcome)
        {
            errors.push(err);
        }

        if outcome.inbox_migrated > 0 || outcome.sent_migrated > 0 {
            tracing::info!(
                inbox_migrated = outcome.inbox_migrated,
                inbox_skipped_expired = outcome.inbox_skipped_expired,
                inbox_skipped_duplicate = outcome.inbox_skipped_duplicate,
                sent_migrated = outcome.sent_migrated,
                sent_skipped_duplicate = outcome.sent_skipped_duplicate,
                "migrated legacy v0.2.14 PO Box files into unified envelope store"
            );
        }

        Ok((outcome, errors))
    }

    fn migrate_legacy_inbox_locked(
        &self,
        legacy_inbox_path: &Path,
        now_unix: i64,
        outcome: &mut LegacyPoboxMigrationOutcome,
    ) -> Result<()> {
        let now_u64 = now_unix.max(0) as u64;
        let max_received_unix = now_unix.saturating_add(POBOX_CLOCK_SKEW_SECS);
        let Some(bytes) =
            read_private_file_bounded_readonly(legacy_inbox_path, MAX_LEGACY_INBOX_FILE_BYTES)
                .map_err(|err| legacy_file_validation_err(legacy_inbox_path, err))?
        else {
            return Ok(());
        };
        let parsed: LegacyV1InboxFile = serde_json::from_slice(&bytes)
            .map_err(|err| legacy_file_validation_err(legacy_inbox_path, err))?;
        if parsed.version != 1 {
            return Err(legacy_file_validation_err(
                legacy_inbox_path,
                format!("unsupported version {} (expected 1)", parsed.version),
            ));
        }

        struct ValidatedLegacyInboxItem {
            lane: EnvelopeLane,
            app: &'static str,
            pinned: bool,
            sender_pubkey_hex: String,
            msg_id: [u8; POBOX_ID_LEN],
            msg_id_hex: String,
            sent_at_unix: i64,
            received_at_unix: i64,
            expires_at_unix: u64,
            shout_seq: Option<u64>,
            payload: Vec<u8>,
        }

        // Validate every entry strictly up front before mutating any state on disk.
        let mut validated = Vec::with_capacity(parsed.entries.len());
        for entry in parsed.entries {
            validate_sender_pubkey_hex(&entry.sender_pubkey_hex)
                .map_err(|err| legacy_file_validation_err(legacy_inbox_path, err))?;
            let msg_id = decode_lower_hex_fixed::<POBOX_ID_LEN>(&entry.msg_id_hex, "msg_id")
                .map_err(|err| legacy_file_validation_err(legacy_inbox_path, err))?;
            let (lane, app, pinned, max_len) = match entry.kind {
                LegacyV1InboxKind::DirectText => (
                    EnvelopeLane::Direct,
                    POBOX_APP_DM,
                    false,
                    MAX_DIRECT_ENVELOPE_BYTES,
                ),
                LegacyV1InboxKind::Shout => (
                    EnvelopeLane::Shout,
                    POBOX_APP_SHOUT,
                    false,
                    MAX_SHOUT_ENVELOPE_BYTES,
                ),
                LegacyV1InboxKind::PinnedShout => (
                    EnvelopeLane::Shout,
                    POBOX_APP_SHOUT,
                    true,
                    MAX_SHOUT_ENVELOPE_BYTES,
                ),
            };
            let payload = entry.body_text.into_bytes();
            if payload.len() > max_len {
                return Err(legacy_file_validation_err(
                    legacy_inbox_path,
                    format!(
                        "{:?} entry payload ({} bytes) exceeds maximum {max_len} bytes",
                        lane,
                        payload.len()
                    ),
                ));
            }
            let effective_received = entry.received_at_unix.min(max_received_unix).max(0) as u64;
            let expires_at_unix = effective_received.saturating_add(ENVELOPE_TTL_SECS);
            validated.push(ValidatedLegacyInboxItem {
                lane,
                app,
                pinned,
                sender_pubkey_hex: entry.sender_pubkey_hex,
                msg_id,
                msg_id_hex: entry.msg_id_hex,
                sent_at_unix: entry.sent_at_unix,
                received_at_unix: entry.received_at_unix,
                expires_at_unix,
                shout_seq: entry.shout_seq,
                payload,
            });
        }

        let (mut items, mut cursors) = self.index_store().read_locked()?;
        let mut cursors_changed = false;
        if parsed.shout_cursor > cursors.shout_cursor {
            cursors.shout_cursor = parsed.shout_cursor;
            cursors_changed = true;
        }
        if cursors.last_direct_poll_unix.is_none()
            && let Some(ts) = parsed.last_direct_poll_unix
        {
            cursors.last_direct_poll_unix = Some(ts);
            cursors_changed = true;
        }

        let mut written_paths: Vec<(String, String, PathBuf)> = Vec::new();
        let mut skipped_expired = 0usize;
        let mut skipped_duplicate = 0usize;

        let commit_res: Result<usize> = (|| {
            for item in validated {
                if item.expires_at_unix <= now_u64 {
                    skipped_expired += 1;
                    continue;
                }
                if items.iter().any(|e| {
                    e.sender_pubkey_hex == item.sender_pubkey_hex
                        && e.msg_id_hex == item.msg_id_hex
                }) {
                    skipped_duplicate += 1;
                    continue;
                }
                if written_paths.is_empty() {
                    ensure_private_dir(&self.envelopes_dir())?;
                }
                let path = self.payload_path(&item.sender_pubkey_hex, &item.msg_id)?;
                atomic_write_private(&path, &item.payload)?;
                written_paths.push((
                    item.sender_pubkey_hex.clone(),
                    item.msg_id_hex.clone(),
                    path,
                ));
                items.push(EnvelopeMeta {
                    lane: item.lane,
                    app: item.app.to_owned(),
                    sender_pubkey_hex: item.sender_pubkey_hex,
                    msg_id_hex: item.msg_id_hex,
                    sent_at_unix: item.sent_at_unix,
                    received_at_unix: item.received_at_unix,
                    expires_at_unix: item.expires_at_unix,
                    byte_len: item.payload.len(),
                    shout_seq: item.shout_seq,
                    pinned: item.pinned,
                });
            }

            if !written_paths.is_empty() || cursors_changed {
                let evicted = self.write_index_bounded_locked(&mut items, &cursors)?;
                self.wipe_evicted_blobs(&evicted);
                let mut survived = 0usize;
                for (s_hex, m_hex, path) in &written_paths {
                    if items
                        .iter()
                        .any(|e| e.sender_pubkey_hex == *s_hex && e.msg_id_hex == *m_hex)
                    {
                        survived += 1;
                    } else {
                        let _ = wipe_and_remove_private_file(path);
                    }
                }
                Ok(survived)
            } else {
                Ok(0)
            }
        })();

        let migrated_count = match commit_res {
            Ok(n) => n,
            Err(err) => {
                for (_, _, path) in &written_paths {
                    let _ = wipe_and_remove_private_file(path);
                }
                return Err(err);
            }
        };

        // Commit succeeded atomically: now zero-wipe and delete legacy plaintext `inbox.json`.
        wipe_and_remove_private_file(legacy_inbox_path)?;

        outcome.inbox_migrated = migrated_count;
        outcome.inbox_skipped_expired = skipped_expired;
        outcome.inbox_skipped_duplicate = skipped_duplicate;
        outcome.inbox_wiped = true;
        Ok(())
    }

    fn migrate_legacy_sent_dms_locked(
        &self,
        legacy_sent_path: &Path,
        pobox_dir: &Path,
        outcome: &mut LegacyPoboxMigrationOutcome,
    ) -> Result<()> {
        let Some(bytes) =
            read_private_file_bounded_readonly(legacy_sent_path, MAX_LEGACY_SENT_DMS_FILE_BYTES)
                .map_err(|err| legacy_file_validation_err(legacy_sent_path, err))?
        else {
            return Ok(());
        };
        let parsed: LegacyV1SentDmsFile = serde_json::from_slice(&bytes)
            .map_err(|err| legacy_file_validation_err(legacy_sent_path, err))?;
        if parsed.version != 1 {
            return Err(legacy_file_validation_err(
                legacy_sent_path,
                format!("unsupported version {} (expected 1)", parsed.version),
            ));
        }

        // Validate every entry strictly up front before mutating sent_envelopes.json.
        for entry in &parsed.entries {
            if !is_lower_hex_of_len(&entry.msg_id_hex, POBOX_ID_LEN * 2) {
                return Err(legacy_file_validation_err(
                    legacy_sent_path,
                    "invalid msg_id_hex: expected 32 lowercase hex chars",
                ));
            }
        }

        let (mut existing, ()) = self.sent_store().read_locked()?;
        let mut migrated = 0usize;
        let mut skipped_duplicate = 0usize;
        for entry in parsed.entries {
            if existing.iter().any(|e| e.msg_id_hex == entry.msg_id_hex) {
                skipped_duplicate += 1;
                continue;
            }
            existing.push(SentEnvelopeMeta {
                msg_id_hex: entry.msg_id_hex,
                app: POBOX_APP_DM.to_owned(),
                recipient: entry.recipient,
                sent_at_unix: entry.sent_at_unix,
                body_text: entry.body_text,
                delivered_devices: entry.delivered_devices,
            });
            migrated += 1;
        }

        if migrated > 0 {
            ensure_private_dir(pobox_dir)?;
            // Preserve chronological order so ring eviction drops oldest entries first.
            existing.sort_by_key(|e| e.sent_at_unix);
            let _ = self.sent_store().write_locked(&mut existing, &())?;
        }

        // Commit succeeded atomically: now zero-wipe and delete legacy plaintext `sent_dms.json`.
        wipe_and_remove_private_file(legacy_sent_path)?;

        outcome.sent_migrated = migrated;
        outcome.sent_skipped_duplicate = skipped_duplicate;
        outcome.sent_wiped = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::state::{InMemoryHotKeychain, open_hot_keychain};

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
        let kc = open_hot_keychain(&dir).unwrap();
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

        let dbg = format!("{expired:?}");
        assert!(dbg.contains("door_dk: \"<redacted>\""));
        assert!(dbg.contains("door_secret: \"<redacted>\""));
        assert!(!dbg.contains("bbbb"));
        assert!(!dbg.contains("aaaa"));

        let index_path = doors_index_path(&dir);
        let index_text = fs::read_to_string(&index_path).unwrap();
        assert!(!index_text.contains(&hex::encode(expired.door_secret.as_bytes())));
        assert!(!index_text.contains(&hex::encode(&expired.door_dk)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&index_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_door_secret(&kc, &expired.door_id).unwrap().unwrap();
        assert_eq!(loaded.door_id, expired.door_id);
        assert_eq!(loaded.group_id, gid);
        assert_eq!(loaded.door_dk, expired.door_dk);
        assert_eq!(loaded.door_secret, expired.door_secret);
        assert_eq!(loaded.expires_at_unix, expired.expires_at_unix);
        assert_eq!(loaded.door_open_payload_cbor, expired.door_open_payload_cbor);

        assert_eq!(sweep_expired_door_keys(&store, &kc, 1_500).unwrap(), 1);
        assert!(load_door_secret(&kc, &expired.door_id).unwrap().is_none());
        assert!(load_door_secret(&kc, &live.door_id).unwrap().is_some());
        assert_eq!(list_door_index(&store).unwrap().len(), 1);

        delete_door_secret(&store, &kc, &live.door_id).unwrap();
        assert!(load_door_secret(&kc, &live.door_id).unwrap().is_none());
        assert!(list_door_index(&store).unwrap().is_empty());

        let mem_kc = InMemoryHotKeychain::new();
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
        assert!(
            !cache
                .check_and_record(sender, msg_id_from_u64(1), now - 50, now)
                .unwrap()
        );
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

        let mut reloaded = PoboxReplayCache::load(&store, &gid).unwrap();
        assert_eq!(reloaded.total_entries(), 1);
        assert!(
            !reloaded
                .check_and_record(sender, msg_id_from_u64(1), now - 60, now)
                .unwrap()
        );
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
        assert!(
            cache
                .check_and_record(sender, msg_id_from_u64(2), jumped_now - 10, jumped_now)
                .unwrap()
        );
        cache.save(&store, &gid).unwrap();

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
        cache.max_now_seen_unix = jumped_now;
        cache.save(&store, &gid).unwrap();

        let (old, new) = reset_clock_watermark(&store, &gid, real_now).unwrap();
        assert_eq!(old, jumped_now);
        assert_eq!(new, real_now);

        let (old2, new2) = reset_clock_watermark(&store, &gid, real_now + 500).unwrap();
        assert_eq!(old2, real_now);
        assert_eq!(new2, real_now);

        let mut reloaded = PoboxReplayCache::load(&store, &gid).unwrap();
        assert_eq!(reloaded.max_now_seen_unix, real_now);
        assert_eq!(reloaded.total_entries(), 1);
        assert_eq!(reloaded.min_accepted_sent_at(&sender), Some(real_now - 100));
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
        assert!(
            !cache
                .check_and_record_with_limits(sender, msg_id_from_u64(40), now - 200, now, 3, 100)
                .unwrap()
        );
        assert!(
            cache
                .check_and_record_with_limits(sender, msg_id_from_u64(50), now - 50, now, 3, 100)
                .unwrap()
        );
        assert_eq!(cache.min_accepted_sent_at(&sender), Some(now - 200));
        assert!(
            !cache
                .check_and_record_with_limits(sender, msg_id_from_u64(60), now - 200, now, 3, 100)
                .unwrap()
        );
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
    fn cc10_save_door_secret_rejects_removed_pen_under_state_lock() {
        let dir = temp_store_dir("cc10-door-lock");
        let mut store = ClientStore::open(dir.clone()).unwrap();
        let kc = open_hot_keychain(&dir).unwrap();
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

        store.remove_pen(&gid).unwrap();
        assert!(save_door_secret(&store, &kc, &door).is_err());
        assert!(save_door_secret_for_pen(&store, &kc, &door).is_err());
        assert!(load_door_secret(&kc, &door.door_id).unwrap().is_none());
        assert!(list_door_index(&store).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pobox_envelope_store_sender_scoped_delete_tombstone_ttl_filter_and_bounds() {
        let dir = temp_store_dir("envelopes");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);
        let sender_a = hogman_dag::Ed25519SecretKey::generate().unwrap().public_key();
        let sender_b = hogman_dag::Ed25519SecretKey::generate().unwrap().public_key();
        let sender_a_hex = sender_a.to_hex();
        let sender_b_hex = sender_b.to_hex();
        let shared_id = msg_id_from_u64(42);
        let now = 1_750_000_000i64;

        // Path traversal on load_payload rejected fail-closed.
        assert!(env_store.load_payload("../evil", &shared_id).is_err());

        // 1. Two distinct senders with the same msg_id do not collide on disk.
        let p_a = PendingEnvelope {
            lane: EnvelopeLane::Direct,
            app: "alpha/v1".to_owned(),
            sender_pk: *sender_a.as_bytes(),
            msg_id: shared_id,
            sent_at_unix: now,
            shout_seq: None,
            pinned: false,
            payload: br#"{"n":1}"#.to_vec(),
        };
        let p_b = PendingEnvelope {
            lane: EnvelopeLane::Direct,
            app: "beta/v1".to_owned(),
            sender_pk: *sender_b.as_bytes(),
            msg_id: shared_id,
            sent_at_unix: now,
            shout_seq: None,
            pinned: false,
            payload: b"from-b".to_vec(),
        };
        assert!(env_store.store_untracked(&p_a, now).unwrap());
        assert!(!env_store.store_untracked(&p_a, now).unwrap());
        assert!(env_store.store_untracked(&p_b, now + 5).unwrap());

        assert_eq!(
            env_store
                .load_payload(&sender_a_hex, &shared_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            br#"{"n":1}"#
        );
        assert_eq!(
            env_store
                .load_payload(&sender_b_hex, &shared_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"from-b"
        );

        // 2. Sender-scoped delete zero-wipes sender_a, leaves sender_b intact, and tombstones replay.json!
        assert!(env_store.delete(&sender_a, &shared_id).unwrap());
        assert!(!env_store.delete(&sender_a, &shared_id).unwrap());
        assert!(env_store.load_payload(&sender_a_hex, &shared_id).unwrap().is_none());
        assert!(env_store.load_payload(&sender_b_hex, &shared_id).unwrap().is_some());

        // Post-delete resurrection via record_and_store_batch_atomic MUST be blocked by tombstone!
        let res = env_store
            .record_and_store_batch_atomic(&[p_a], now + 10, None)
            .unwrap();
        assert_eq!(res.accepted_count, 0);
        assert_eq!(res.duplicate_count, 1);
        assert!(env_store.load_payload(&sender_a_hex, &shared_id).unwrap().is_none());

        // 3. 7-day TTL sweep removes expired blobs and preserves fresh ones.
        let fresh_id = msg_id_from_u64(99);
        let p_fresh = PendingEnvelope {
            lane: EnvelopeLane::Direct,
            app: "beta/v1".to_owned(),
            sender_pk: *sender_b.as_bytes(),
            msg_id: fresh_id,
            sent_at_unix: now + 1000,
            shout_seq: None,
            pinned: false,
            payload: b"fresh".to_vec(),
        };
        assert!(env_store.store_untracked(&p_fresh, now + 1000).unwrap());
        let swept = env_store
            .sweep_expired(((now + 5) as u64) + ENVELOPE_TTL_SECS)
            .unwrap();
        assert_eq!(swept, 1);
        assert!(!env_store.payload_path(&sender_b_hex, &shared_id).unwrap().exists());
        assert!(env_store.payload_path(&sender_b_hex, &fresh_id).unwrap().exists());

        // 4. Indexed ?app= filter + composite cursor + shout_seq cursor (never touches non-matching .bin!).
        let m1 = msg_id_from_u64(101);
        let m2 = msg_id_from_u64(102);
        let m3 = msg_id_from_u64(103);
        let s1 = msg_id_from_u64(201);
        let s2 = msg_id_from_u64(202);
        for (id, lane, app, rx_ts, seq, payload) in [
            (m3, EnvelopeLane::Direct, "alpha/v1", now + 3000, None, b"a3".as_slice()),
            (m1, EnvelopeLane::Direct, "alpha/v1", now + 2000, None, b"a1".as_slice()),
            (m2, EnvelopeLane::Direct, "beta/v1", now + 2500, None, b"b2".as_slice()),
            (s1, EnvelopeLane::Shout, POBOX_APP_SHOUT, now + 2100, Some(1), b"sh1".as_slice()),
            (s2, EnvelopeLane::Shout, POBOX_APP_SHOUT, now + 2200, Some(2), b"sh2".as_slice()),
        ] {
            env_store
                .store_untracked(
                    &PendingEnvelope {
                        lane,
                        app: app.to_owned(),
                        sender_pk: *sender_a.as_bytes(),
                        msg_id: id,
                        sent_at_unix: now,
                        shout_seq: seq,
                        pinned: seq == Some(2),
                        payload: payload.to_vec(),
                    },
                    rx_ts,
                )
                .unwrap();
        }
        // Delete m2's .bin to prove indexed ?app=alpha/v1 query never touches non-matching .bin!
        fs::remove_file(env_store.payload_path(&sender_a_hex, &m2).unwrap()).unwrap();
        let alpha = env_store
            .list_filtered(Some(EnvelopeLane::Direct), Some("alpha/v1"), None, None)
            .unwrap();
        assert_eq!(alpha.len(), 2);
        assert_eq!(alpha[0].msg_id_hex, hex::encode(m1));
        assert_eq!(alpha[1].msg_id_hex, hex::encode(m3));

        // Composite cursor survives deletion of cursor item.
        let cursor_m1 = alpha[0].cursor();
        assert!(env_store.delete(&sender_a, &m1).unwrap());
        let after_m1 = env_store
            .list_filtered(Some(EnvelopeLane::Direct), Some("alpha/v1"), Some(&cursor_m1), Some(1))
            .unwrap();
        assert_eq!(after_m1.len(), 1);
        assert_eq!(after_m1[0].msg_id_hex, hex::encode(m3));

        // Numeric shout_seq cursor + monotonic shout_cursor + direct poll timestamp.
        let shouts_after_1 = env_store
            .list_filtered(Some(EnvelopeLane::Shout), None, Some("1"), None)
            .unwrap();
        assert_eq!(shouts_after_1.len(), 1);
        assert_eq!(shouts_after_1[0].shout_seq, Some(2));
        assert!(shouts_after_1[0].pinned);

        assert_eq!(env_store.shout_cursor().unwrap(), 0);
        assert_eq!(env_store.advance_shout_cursor(4).unwrap(), 4);
        assert_eq!(env_store.advance_shout_cursor(2).unwrap(), 4);
        assert_eq!(env_store.last_direct_poll_unix().unwrap(), None);
        assert_eq!(env_store.record_last_direct_poll_unix(now).unwrap(), now);
        assert_eq!(env_store.record_last_direct_poll_unix(now - 50).unwrap(), now);
        assert_eq!(env_store.last_direct_poll_unix().unwrap(), Some(now));

        // 5. Cumulative `.bin` disk byte cap + index JSON byte cap zero-wipe evicted blobs!
        let cap_gid = GroupId::generate().unwrap();
        let tight_store = PoboxEnvelopeStore::with_limits(&dir, cap_gid, 4, 2_000, 1_400);
        for i in 1u64..=3 {
            tight_store
                .store_untracked(
                    &PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: POBOX_APP_DM.to_owned(),
                        sender_pk: *sender_a.as_bytes(),
                        msg_id: msg_id_from_u64(i),
                        sent_at_unix: now + i as i64,
                        shout_seq: None,
                        pinned: false,
                        payload: vec![i as u8; 1_000],
                    },
                    now + i as i64,
                )
                .unwrap();
        }
        let retained = tight_store.list().unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].msg_id_hex, hex::encode(msg_id_from_u64(2)));
        assert_eq!(retained[1].msg_id_hex, hex::encode(msg_id_from_u64(3)));
        assert!(
            !tight_store
                .payload_path(&sender_a_hex, &msg_id_from_u64(1))
                .unwrap()
                .exists(),
            "oldest .bin exceeding cumulative byte cap must be zero-wiped and unlinked"
        );
        let idx_bytes = fs::read(tight_store.index_store().path()).unwrap();
        assert!(idx_bytes.len() <= 1_400);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sent_envelope_ring_persists_private_dedups_and_bounds_to_500() {
        let dir = temp_store_dir("sent-envelopes");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);

        assert!(env_store.list_sent().unwrap().is_empty());
        let first = SentEnvelopeMeta {
            msg_id_hex: hex::encode(msg_id_from_u64(1)),
            app: POBOX_APP_DM.to_owned(),
            recipient: "bob".to_owned(),
            sent_at_unix: 1_700_000_001,
            body_text: "hello bob".to_owned(),
            delivered_devices: 2,
        };
        env_store.append_sent(first.clone()).unwrap();
        env_store.append_sent(first.clone()).unwrap();
        assert_eq!(env_store.list_sent().unwrap(), vec![first]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(env_store.sent_store().path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        for i in 2u64..=(MAX_SENT_ENVELOPE_ENTRIES as u64 + 15) {
            env_store
                .append_sent(SentEnvelopeMeta {
                    msg_id_hex: hex::encode(msg_id_from_u64(i)),
                    app: POBOX_APP_DM.to_owned(),
                    recipient: "carol".to_owned(),
                    sent_at_unix: 1_700_000_000 + i as i64,
                    body_text: format!("msg {i}"),
                    delivered_devices: 1,
                })
                .unwrap();
        }
        let bounded = env_store.list_sent().unwrap();
        assert_eq!(bounded.len(), MAX_SENT_ENVELOPE_ENTRIES);
        assert_eq!(bounded[0].body_text, "msg 16");
        assert_eq!(
            bounded[MAX_SENT_ENVELOPE_ENTRIES - 1].body_text,
            format!("msg {}", MAX_SENT_ENVELOPE_ENTRIES + 15)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v1_migration_fast_path_creates_zero_lock_or_dirs() {
        let dir = temp_store_dir("legacy-fast-path");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);
        assert!(!dir.exists());

        let outcome = env_store
            .migrate_legacy_v1_files_if_present(1_750_000_000)
            .unwrap();
        assert_eq!(outcome, LegacyPoboxMigrationOutcome::default());
        assert!(
            !dir.exists(),
            "fast path must not create state_dir or .state.lock when legacy files are absent"
        );
    }

    #[test]
    fn legacy_v1_migration_merges_with_existing_v2_index_skips_expired_and_wipes_legacy_files() {
        let dir = temp_store_dir("legacy-merge-wipe");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);
        let sender_a = hogman_dag::Ed25519SecretKey::generate().unwrap().public_key();
        let sender_b = hogman_dag::Ed25519SecretKey::generate().unwrap().public_key();
        let now = 1_750_000_000i64;

        // Pre-populate envelopes/index.json and sent_envelopes.json to simulate a host upgrading
        // 0.2.14 -> 0.2.15/0.2.16 -> 0.2.17 where v2 stores ALREADY exist!
        let existing_id = msg_id_from_u64(10);
        let existing_env = PendingEnvelope {
            lane: EnvelopeLane::Direct,
            app: POBOX_APP_DM.to_owned(),
            sender_pk: *sender_a.as_bytes(),
            msg_id: existing_id,
            sent_at_unix: now - 50,
            shout_seq: None,
            pinned: false,
            payload: b"v2-authoritative-payload".to_vec(),
        };
        assert!(env_store.store_untracked(&existing_env, now - 40).unwrap());
        assert_eq!(env_store.advance_shout_cursor(5).unwrap(), 5);
        assert_eq!(env_store.last_direct_poll_unix().unwrap(), None);

        let existing_sent_id = hex::encode(msg_id_from_u64(900));
        env_store
            .append_sent(SentEnvelopeMeta {
                msg_id_hex: existing_sent_id.clone(),
                app: POBOX_APP_DM.to_owned(),
                recipient: "bob".to_owned(),
                sent_at_unix: now - 10,
                body_text: "v2 sent message".to_owned(),
                delivered_devices: 2,
            })
            .unwrap();

        let dm_id = msg_id_from_u64(11);
        let shout_id = msg_id_from_u64(12);
        let pinned_id = msg_id_from_u64(13);
        let expired_id = msg_id_from_u64(14);

        let legacy_inbox = serde_json::json!({
            "version": 1,
            "shout_cursor": 12,
            "last_direct_poll_unix": now - 30,
            "entries": [
                {
                    "kind": "direct_text",
                    "sender_pubkey_hex": sender_a.to_hex(),
                    "msg_id_hex": hex::encode(existing_id),
                    "sent_at_unix": now - 50,
                    "received_at_unix": now - 40,
                    "body_text": "stale-legacy-duplicate-must-not-overwrite"
                },
                {
                    "kind": "direct_text",
                    "sender_pubkey_hex": sender_b.to_hex(),
                    "msg_id_hex": hex::encode(dm_id),
                    "sent_at_unix": now - 100,
                    "received_at_unix": now - 90,
                    "body_text": "hello from v0.2.14"
                },
                {
                    "kind": "shout",
                    "sender_pubkey_hex": sender_a.to_hex(),
                    "msg_id_hex": hex::encode(shout_id),
                    "sent_at_unix": now - 80,
                    "received_at_unix": now - 70,
                    "shout_seq": 7,
                    "body_text": "regular v1 shout"
                },
                {
                    "kind": "pinned_shout",
                    "sender_pubkey_hex": sender_a.to_hex(),
                    "msg_id_hex": hex::encode(pinned_id),
                    "sent_at_unix": now - 60,
                    "received_at_unix": now - 55,
                    "shout_seq": 9,
                    "body_text": "pinned v1 shout"
                },
                {
                    "kind": "direct_text",
                    "sender_pubkey_hex": sender_b.to_hex(),
                    "msg_id_hex": hex::encode(expired_id),
                    "sent_at_unix": now - (ENVELOPE_TTL_SECS as i64) - 50,
                    "received_at_unix": now - (ENVELOPE_TTL_SECS as i64),
                    "body_text": "already expired legacy dm"
                }
            ]
        });
        let legacy_sent = serde_json::json!({
            "version": 1,
            "entries": [
                {
                    "msg_id_hex": existing_sent_id,
                    "recipient": "bob",
                    "sent_at_unix": now - 10,
                    "body_text": "duplicate sent dm",
                    "delivered_devices": 1
                },
                {
                    "msg_id_hex": hex::encode(msg_id_from_u64(901)),
                    "recipient": "alice",
                    "sent_at_unix": now - 300,
                    "body_text": "older v1 sent dm",
                    "delivered_devices": 1
                },
                {
                    "msg_id_hex": hex::encode(msg_id_from_u64(902)),
                    "recipient": "carol",
                    "sent_at_unix": now - 200,
                    "body_text": "newer v1 sent dm",
                    "delivered_devices": 3
                }
            ]
        });

        let pobox_dir = pen_pobox_dir(&dir, &gid);
        let inbox_path = pobox_dir.join("inbox.json");
        let sent_path = pobox_dir.join("sent_dms.json");
        atomic_write_private(&inbox_path, &serde_json::to_vec_pretty(&legacy_inbox).unwrap())
            .unwrap();
        atomic_write_private(&sent_path, &serde_json::to_vec_pretty(&legacy_sent).unwrap())
            .unwrap();

        let out = env_store.migrate_legacy_v1_files_if_present(now).unwrap();
        assert_eq!(
            out,
            LegacyPoboxMigrationOutcome {
                inbox_migrated: 3,
                inbox_skipped_expired: 1,
                inbox_skipped_duplicate: 1,
                sent_migrated: 2,
                sent_skipped_duplicate: 1,
                inbox_wiped: true,
                sent_wiped: true,
            }
        );

        // Legacy plaintext files MUST be zero-wiped & removed (NEVER kept as `.v1.bak`).
        assert!(!inbox_path.exists());
        assert!(!sent_path.exists());
        assert!(!pobox_dir.join("inbox.json.v1.bak").exists());
        assert!(!pobox_dir.join("sent_dms.json.v1.bak").exists());

        // Cursors preserved (`max(5, 12) = 12` and `last_direct_poll_unix` populated from None).
        assert_eq!(env_store.shout_cursor().unwrap(), 12);
        assert_eq!(env_store.last_direct_poll_unix().unwrap(), Some(now - 30));

        // Verify merged envelopes + exact payload bytes + 0600 permissions + non-overwrite of duplicate.
        let listed = env_store.list().unwrap();
        assert_eq!(listed.len(), 4);
        assert!(listed.iter().all(|m| m.msg_id_hex != hex::encode(expired_id)));

        let dm_meta = listed.iter().find(|m| m.msg_id_hex == hex::encode(dm_id)).unwrap();
        assert_eq!(dm_meta.lane, EnvelopeLane::Direct);
        assert_eq!(dm_meta.app, POBOX_APP_DM);
        assert!(!dm_meta.pinned);
        assert_eq!(
            dm_meta.expires_at_unix,
            ((now - 90) as u64).saturating_add(ENVELOPE_TTL_SECS)
        );
        assert_eq!(
            env_store
                .load_payload(&sender_b.to_hex(), &dm_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"hello from v0.2.14"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_mode = fs::metadata(env_store.payload_path(&sender_b.to_hex(), &dm_id).unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(bin_mode, 0o600);
        }

        let shout_meta = listed
            .iter()
            .find(|m| m.msg_id_hex == hex::encode(shout_id))
            .unwrap();
        assert_eq!(shout_meta.lane, EnvelopeLane::Shout);
        assert_eq!(shout_meta.app, POBOX_APP_SHOUT);
        assert!(!shout_meta.pinned);
        assert_eq!(shout_meta.shout_seq, Some(7));

        let pinned_meta = listed
            .iter()
            .find(|m| m.msg_id_hex == hex::encode(pinned_id))
            .unwrap();
        assert_eq!(pinned_meta.lane, EnvelopeLane::Shout);
        assert_eq!(pinned_meta.app, POBOX_APP_SHOUT);
        assert!(pinned_meta.pinned);
        assert_eq!(pinned_meta.shout_seq, Some(9));

        assert_eq!(
            env_store
                .load_payload(&sender_a.to_hex(), &existing_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"v2-authoritative-payload"
        );

        // Verify merged sent_envelopes.json chronological order and dedup.
        let sent = env_store.list_sent().unwrap();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0].body_text, "older v1 sent dm");
        assert_eq!(sent[0].app, POBOX_APP_DM);
        assert_eq!(sent[1].body_text, "newer v1 sent dm");
        assert_eq!(sent[1].delivered_devices, 3);
        assert_eq!(sent[2].body_text, "v2 sent message");

        // Second run is a clean idempotent no-op.
        assert_eq!(
            env_store.migrate_legacy_v1_files_if_present(now).unwrap(),
            LegacyPoboxMigrationOutcome::default()
        );

        // Cursor non-regression: if a legacy file somehow arrives with lower cursors while
        // existing cursors are already set, existing cursors win.
        let lower_cursor_inbox = serde_json::json!({
            "version": 1,
            "shout_cursor": 3,
            "last_direct_poll_unix": now - 999,
            "entries": []
        });
        atomic_write_private(
            &inbox_path,
            &serde_json::to_vec_pretty(&lower_cursor_inbox).unwrap(),
        )
        .unwrap();
        let out2 = env_store.migrate_legacy_v1_files_if_present(now).unwrap();
        assert!(out2.inbox_wiped);
        assert!(!inbox_path.exists());
        assert_eq!(env_store.shout_cursor().unwrap(), 12);
        assert_eq!(env_store.last_direct_poll_unix().unwrap(), Some(now - 30));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v1_migration_fails_closed_and_leaves_legacy_files_untouched() {
        let dir = temp_store_dir("legacy-fail-closed");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);
        let pobox_dir = pen_pobox_dir(&dir, &gid);
        let inbox_path = pobox_dir.join("inbox.json");
        let sent_path = pobox_dir.join("sent_dms.json");
        let sender_hex = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key()
            .to_hex();
        let now = 1_750_000_000i64;

        // 1. Corrupt JSON in inbox.json -> fails closed, file untouched.
        atomic_write_private(&inbox_path, b"{not valid json").unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert_eq!(fs::read(&inbox_path).unwrap(), b"{not valid json");

        // 2. Unknown field in inbox.json (`deny_unknown_fields`) -> fails closed, file untouched.
        let unknown_field = serde_json::json!({
            "version": 1,
            "unexpected": true,
            "entries": []
        });
        atomic_write_private(&inbox_path, &serde_json::to_vec(&unknown_field).unwrap()).unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert!(inbox_path.exists());

        // 3. Unsupported version != 1 -> fails closed, file untouched.
        let bad_ver = serde_json::json!({ "version": 2, "entries": [] });
        atomic_write_private(&inbox_path, &serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert!(inbox_path.exists());

        // 4. Invalid sender_pubkey_hex / msg_id_hex -> fails closed before writing any .bin.
        let bad_hex = serde_json::json!({
            "version": 1,
            "entries": [
                {
                    "kind": "direct_text",
                    "sender_pubkey_hex": sender_hex.clone(),
                    "msg_id_hex": hex::encode(msg_id_from_u64(1)),
                    "sent_at_unix": now - 5,
                    "received_at_unix": now - 5,
                    "body_text": "valid first entry"
                },
                {
                    "kind": "direct_text",
                    "sender_pubkey_hex": "NOT_HEX",
                    "msg_id_hex": hex::encode(msg_id_from_u64(2)),
                    "sent_at_unix": now - 4,
                    "received_at_unix": now - 4,
                    "body_text": "bad second entry"
                }
            ]
        });
        atomic_write_private(&inbox_path, &serde_json::to_vec(&bad_hex).unwrap()).unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert!(inbox_path.exists());
        assert!(
            env_store.list().unwrap().is_empty(),
            "partial write must not occur when any entry fails validation"
        );

        // 5. Oversized shout payload -> fails closed, file untouched.
        let oversized_shout = serde_json::json!({
            "version": 1,
            "entries": [{
                "kind": "shout",
                "sender_pubkey_hex": sender_hex,
                "msg_id_hex": hex::encode(msg_id_from_u64(3)),
                "sent_at_unix": now - 5,
                "received_at_unix": now - 5,
                "body_text": "x".repeat(MAX_SHOUT_ENVELOPE_BYTES + 1)
            }]
        });
        atomic_write_private(&inbox_path, &serde_json::to_vec(&oversized_shout).unwrap()).unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert!(inbox_path.exists());
        fs::remove_file(&inbox_path).unwrap();

        // 6. Corrupt / bad-version / invalid-hex sent_dms.json -> fails closed, untouched.
        atomic_write_private(&sent_path, b"corrupt").unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert_eq!(fs::read(&sent_path).unwrap(), b"corrupt");

        let bad_sent = serde_json::json!({
            "version": 1,
            "entries": [{
                "msg_id_hex": "UPPERCASE_INVALID_HEX_0000000000",
                "recipient": "bob",
                "sent_at_unix": now - 5,
                "body_text": "hi",
                "delivered_devices": 1
            }]
        });
        atomic_write_private(&sent_path, &serde_json::to_vec(&bad_sent).unwrap()).unwrap();
        assert!(env_store.migrate_legacy_v1_files_if_present(now).is_err());
        assert!(sent_path.exists());
        assert!(env_store.list_sent().unwrap().is_empty());

        // 7. Unix bad permissions (0644) and symlinks fail closed leaving legacy target untouched.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let valid_sent = serde_json::json!({ "version": 1, "entries": [] });
            atomic_write_private(&sent_path, &serde_json::to_vec(&valid_sent).unwrap()).unwrap();
            fs::set_permissions(&sent_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                env_store.migrate_legacy_v1_files_if_present(now).is_err(),
                "0644 sent_dms.json must fail closed"
            );
            assert!(sent_path.exists());
            fs::remove_file(&sent_path).unwrap();

            let decoy = dir.join("decoy.json");
            atomic_write_private(
                &decoy,
                &serde_json::to_vec(&serde_json::json!({ "version": 1, "entries": [] })).unwrap(),
            )
            .unwrap();
            std::os::unix::fs::symlink(&decoy, &inbox_path).unwrap();
            assert!(
                env_store.migrate_legacy_v1_files_if_present(now).is_err(),
                "symlink at inbox.json must fail closed"
            );
            assert!(decoy.exists(), "decoy target must remain untouched");
            fs::remove_file(&inbox_path).unwrap();

            std::os::unix::fs::symlink(&decoy, &sent_path).unwrap();
            assert!(
                env_store.migrate_legacy_v1_files_if_present(now).is_err(),
                "symlink at sent_dms.json must fail closed"
            );
            assert!(decoy.exists(), "decoy target must remain untouched");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v1_migration_clamps_far_future_received_at_expiry() {
        let dir = temp_store_dir("legacy-future-expiry-clamp");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);
        let sender = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let now = 1_750_000_000i64;
        let ten_years_secs = 10i64 * 365 * 86_400;
        let future_received = now + ten_years_secs;
        let future_id = msg_id_from_u64(501);
        let within_skew_id = msg_id_from_u64(502);
        let within_skew_received = now + (POBOX_CLOCK_SKEW_SECS / 2);

        let pobox_dir = pen_pobox_dir(&dir, &gid);
        let inbox_path = pobox_dir.join("inbox.json");
        atomic_write_private(
            &inbox_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [
                    {
                        "kind": "direct_text",
                        "sender_pubkey_hex": sender.to_hex(),
                        "msg_id_hex": hex::encode(future_id),
                        "sent_at_unix": now,
                        "received_at_unix": future_received,
                        "body_text": "far future clock skew"
                    },
                    {
                        "kind": "direct_text",
                        "sender_pubkey_hex": sender.to_hex(),
                        "msg_id_hex": hex::encode(within_skew_id),
                        "sent_at_unix": now,
                        "received_at_unix": within_skew_received,
                        "body_text": "small clock skew"
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let out = env_store.migrate_legacy_v1_files_if_present(now).unwrap();
        assert_eq!(out.inbox_migrated, 2);
        assert!(out.inbox_wiped);
        assert!(!inbox_path.exists());

        let expected_clamped_expiry =
            (now.saturating_add(POBOX_CLOCK_SKEW_SECS) as u64).saturating_add(ENVELOPE_TTL_SECS);
        let expected_skew_expiry = (within_skew_received as u64).saturating_add(ENVELOPE_TTL_SECS);

        let items = env_store.list().unwrap();
        let future_meta = items
            .iter()
            .find(|m| m.msg_id_hex == hex::encode(future_id))
            .unwrap();
        assert_eq!(future_meta.expires_at_unix, expected_clamped_expiry);

        let skew_meta = items
            .iter()
            .find(|m| m.msg_id_hex == hex::encode(within_skew_id))
            .unwrap();
        assert_eq!(skew_meta.expires_at_unix, expected_skew_expiry);

        // Sweeping 1s before clamped expiry keeps the clamped entry; sweeping at clamped expiry
        // zero-wipes and deletes it (never kept indefinitely for 10 years!).
        assert_eq!(
            env_store.sweep_expired(expected_clamped_expiry - 1).unwrap(),
            1
        );
        assert_eq!(env_store.list().unwrap().len(), 1);
        assert_eq!(env_store.sweep_expired(expected_clamped_expiry).unwrap(), 1);
        assert!(env_store.list().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v1_migration_isolates_corrupt_file_migrates_other_and_includes_path_hint() {
        let dir = temp_store_dir("legacy-partial-corrupt");
        let gid = GroupId::generate().unwrap();
        let env_store = PoboxEnvelopeStore::new(&dir, gid);
        let pobox_dir = pen_pobox_dir(&dir, &gid);
        let inbox_path = pobox_dir.join("inbox.json");
        let sent_path = pobox_dir.join("sent_dms.json");
        let sender = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let now = 1_750_000_000i64;

        // Case 1: corrupt inbox.json + valid sent_dms.json via best-effort helper.
        // Valid sent_dms.json MUST migrate and wipe; corrupt inbox.json stays untouched with a
        // warning naming its exact path and move-aside recovery guidance.
        atomic_write_private(&inbox_path, b"{corrupt-inbox").unwrap();
        atomic_write_private(
            &sent_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "msg_id_hex": hex::encode(msg_id_from_u64(701)),
                    "recipient": "alice",
                    "sent_at_unix": now - 10,
                    "body_text": "valid sent echo despite corrupt inbox",
                    "delivered_devices": 1
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let (out1, warnings1) = env_store.migrate_legacy_v1_files_best_effort(now);
        assert_eq!(out1.sent_migrated, 1);
        assert!(out1.sent_wiped);
        assert!(!out1.inbox_wiped);
        assert!(!sent_path.exists(), "valid sent_dms.json must be wiped");
        assert_eq!(
            fs::read(&inbox_path).unwrap(),
            b"{corrupt-inbox",
            "corrupt inbox.json must stay untouched"
        );
        assert_eq!(env_store.list_sent().unwrap().len(), 1);
        assert_eq!(warnings1.len(), 1);
        assert!(
            warnings1[0].contains(&inbox_path.display().to_string()),
            "warning must name exact failing file path: {}",
            warnings1[0]
        );
        assert!(
            warnings1[0].contains("move it aside"),
            "warning must include move-aside recovery hint: {}",
            warnings1[0]
        );

        // Strict helper still returns Err with the exact path + recovery hint.
        let strict_err = env_store
            .migrate_legacy_v1_files_if_present(now)
            .expect_err("strict helper must return Err for corrupt inbox.json")
            .to_string();
        assert!(strict_err.contains(&inbox_path.display().to_string()));
        assert!(strict_err.contains("move it aside"));
        fs::remove_file(&inbox_path).unwrap();

        // Case 2: valid inbox.json + corrupt sent_dms.json via strict helper.
        // Valid inbox.json MUST migrate and wipe; corrupt sent_dms.json stays untouched and Err
        // names sent_dms.json + move-aside guidance.
        let dm_id = msg_id_from_u64(702);
        atomic_write_private(
            &inbox_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "kind": "direct_text",
                    "sender_pubkey_hex": sender.to_hex(),
                    "msg_id_hex": hex::encode(dm_id),
                    "sent_at_unix": now - 20,
                    "received_at_unix": now - 15,
                    "body_text": "valid inbox despite corrupt sent_dms"
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        atomic_write_private(&sent_path, b"{corrupt-sent").unwrap();

        let err2 = env_store
            .migrate_legacy_v1_files_if_present(now)
            .expect_err("strict helper must return Err when sent_dms.json is corrupt")
            .to_string();
        assert!(!inbox_path.exists(), "valid inbox.json must be wiped");
        assert_eq!(
            fs::read(&sent_path).unwrap(),
            b"{corrupt-sent",
            "corrupt sent_dms.json must stay untouched"
        );
        assert_eq!(
            env_store
                .load_payload(&sender.to_hex(), &dm_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"valid inbox despite corrupt sent_dms"
        );
        assert!(err2.contains(&sent_path.display().to_string()));
        assert!(err2.contains("move it aside"));

        let _ = fs::remove_dir_all(&dir);
    }
}
