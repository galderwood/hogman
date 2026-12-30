//! Strictly hot daemon/device keychain ([`HotKeychain`]) storing ONLY the 4 hot slots
//! (`DeviceTransportMasterSeed`, `DeviceHybridKem`, `PenGmk`, `DoorHybridKem`), with Windows
//! DPAPI (`HGDP1`) protection and crash-safe legacy migration (`I-137` Phase 2A).
//!
//! Compile-time security boundary (`#5608`, `RT-15`): [`HotKeychain`] implements ONLY
//! [`HotKeychainStore`] and has zero access to cold `sk_owner` / `owner_dk` / `HGO1` vaults.

use std::path::{Path, PathBuf};
#[cfg(any(windows, test))]
use std::time::{Duration, SystemTime};

#[cfg(windows)]
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(any(windows, test))]
use hogman_dag::CanonicalCbor;
#[cfg(any(windows, test))]
use hogman_dag::GroupId;
#[cfg(any(windows, test))]
use hogman_dag::pobox::DoorOpenPayload;

use crate::{CliError, Result};

use super::fs_security::{
    atomic_write_private, ensure_private_dir, read_private_file_bounded_readonly,
    wipe_and_remove_private_file,
};
#[cfg(any(windows, test))]
use super::pobox::StoredDoorSecret;
#[cfg(any(windows, test))]
use super::types::decode_hybrid_kem_keypair;
use super::types::{HotKeySlot, HotKeychainStore, KeySyncPolicy};

/// Maximum permitted byte size of a single local keychain secret file (`64 KiB`).
pub const MAX_KEYCHAIN_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Magic prefix identifying a Windows DPAPI-protected hot key envelope (`I-137` Phase 2A).
pub const HGDP1_HOT_KEY_MAGIC: &[u8; 5] = b"HGDP1";

/// Canonical backend label for [`HotKeychain`] surfaced in `hogman status` and `hogman doctor`.
pub const fn hot_key_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "windows-dpapi"
    }
    #[cfg(not(windows))]
    {
        "local-file"
    }
}

/// Parses a `<state_dir>/keys/` filename into its exact [`HotKeySlot`], returning `None`
/// for non-hot files (such as owner keys/vaults) or malformed hex identifiers.
#[cfg(any(windows, test))]
pub fn parse_hot_key_slot_filename(file_name: &str) -> Option<HotKeySlot> {
    if file_name == "transport-master-seed.key" {
        return Some(HotKeySlot::DeviceTransportMasterSeed);
    }
    let stem = file_name.strip_suffix(".key")?;
    if let Some(hex_gid) = stem.strip_prefix("device-hybrid-kem-") {
        return GroupId::from_hex(hex_gid)
            .ok()
            .map(HotKeySlot::DeviceHybridKem);
    }
    if let Some(hex_gid) = stem.strip_prefix("pen-gmk-") {
        return GroupId::from_hex(hex_gid).ok().map(HotKeySlot::PenGmk);
    }
    if let Some(hex_did) = stem.strip_prefix("door-hybrid-kem-") {
        let bytes = hex::decode(hex_did).ok()?;
        let door_id: [u8; 16] = bytes.try_into().ok()?;
        return Some(HotKeySlot::DoorHybridKem(door_id));
    }
    None
}

/// Strictly validates that non-`HGDP1` raw bytes match the exact legacy plaintext encoding for
/// `slot` before permitting one-time Windows DPAPI migration or readonly legacy reads
/// (`#6075`, `#6078`).
///
/// Always rejects any payload starting with [`HGDP1_HOT_KEY_MAGIC`] (corrupt `HGDP1` envelopes
/// must fail closed and never fall through to legacy handling) and rejects wrong lengths,
/// all-zero 32-byte keys, invalid KEM keypairs, or malformed/mismatched door-secret CBOR.
#[cfg(any(windows, test))]
pub fn validate_legacy_hot_key_format(slot: &HotKeySlot, raw: &[u8]) -> Result<()> {
    let slot_id = slot.slot_id();
    if raw.starts_with(HGDP1_HOT_KEY_MAGIC) {
        return Err(CliError::Config(format!(
            "refusing legacy migration for hot key slot '{slot_id}': payload carries HGDP1 magic header"
        )));
    }
    match slot {
        HotKeySlot::DeviceTransportMasterSeed => {
            if raw.len() != 32 || !raw.iter().any(|&b| b != 0) {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': expected 32 non-zero bytes, got {} bytes",
                    raw.len()
                )));
            }
            Ok(())
        }
        HotKeySlot::PenGmk(_) => {
            if raw.len() != 32 || !raw.iter().any(|&b| b != 0) {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': expected 32 non-zero bytes, got {} bytes",
                    raw.len()
                )));
            }
            Ok(())
        }
        HotKeySlot::DeviceHybridKem(_) => {
            let kem = decode_hybrid_kem_keypair(raw).map_err(|err| {
                CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': invalid hybrid KEM keypair ({err})"
                ))
            })?;
            drop(kem);
            Ok(())
        }
        HotKeySlot::DoorHybridKem(expected_door_id) => {
            let secret = StoredDoorSecret::from_canonical_cbor(raw).map_err(|err| {
                CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': invalid canonical door secret CBOR ({err})"
                ))
            })?;
            if secret.door_id != *expected_door_id {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': door_id mismatch inside door secret"
                )));
            }
            if !secret.door_secret.as_bytes().iter().any(|&b| b != 0) {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': all-zero door_secret"
                )));
            }
            let kem = decode_hybrid_kem_keypair(&secret.door_dk).map_err(|err| {
                CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': invalid door hybrid KEM keypair ({err})"
                ))
            })?;
            drop(kem);
            let payload =
                DoorOpenPayload::from_canonical_cbor(&secret.door_open_payload_cbor).map_err(
                    |err| {
                        CliError::Config(format!(
                            "corrupt legacy hot key slot '{slot_id}': invalid DoorOpenPayload CBOR ({err})"
                        ))
                    },
                )?;
            if payload.door_id != *expected_door_id || payload.group_id != secret.group_id {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': DoorOpenPayload door_id/group_id mismatch"
                )));
            }
            drop(secret);
            Ok(())
        }
    }
}

/// Minimum age before an interrupted stray `atomic_write_private` temp file for a legacy
/// hot-key slot is eligible for cleanup during Windows migration (`60 s`), preventing any
/// concurrent writer's in-flight temp file from being deleted (`#6088`).
#[cfg(any(windows, test))]
pub const STRAY_SLOT_TEMP_MIN_AGE: Duration = Duration::from_secs(60);

/// Removes stray `atomic_write_private` temp files (`".<slot_id>.key.tmp-<hex>"`) left in
/// `keys_dir` by an interrupted earlier write/migration for `slot` (`#6078`, `#6088`) that are
/// at least [`STRAY_SLOT_TEMP_MIN_AGE`] (`60 s`) old, zero-wiping each regular file via
/// [`wipe_and_remove_private_file`] without touching any fresh temp file or other slot.
#[cfg(any(windows, test))]
pub fn cleanup_stray_slot_temp_files(keys_dir: &Path, slot: &HotKeySlot) -> Result<usize> {
    cleanup_stray_slot_temp_files_older_than(keys_dir, slot, STRAY_SLOT_TEMP_MIN_AGE)
}

/// Removes stray `atomic_write_private` temp files (`".<slot_id>.key.tmp-<hex>"`) for `slot`
/// whose `modified()` timestamp is at least `min_age` older than [`SystemTime::now()`].
///
/// Fails safe by skipping non-regular files, symlinks/reparse points, missing/unreadable
/// timestamps, future timestamps (clock skew), and files younger than `min_age`.
#[cfg(any(windows, test))]
pub fn cleanup_stray_slot_temp_files_older_than(
    keys_dir: &Path,
    slot: &HotKeySlot,
    min_age: Duration,
) -> Result<usize> {
    let meta = match std::fs::symlink_metadata(keys_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(CliError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory or symlink keys directory '{}'",
            keys_dir.display()
        )));
    }
    let prefix = format!(".{}.key.tmp-", slot.slot_id());
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in std::fs::read_dir(keys_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(&prefix) else {
            continue;
        };
        if suffix.is_empty()
            || suffix.len() > 64
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let path = entry.path();
        let entry_meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(CliError::Io(err)),
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.file_type().is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (entry_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
        }
        let Ok(modified) = entry_meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age < min_age {
            continue;
        }
        wipe_and_remove_private_file(&path)?;
        removed += 1;
    }
    Ok(removed)
}

/// Centralized production store for strictly hot daemon/device secrets.
///
/// Implements ONLY [`HotKeychainStore`] — never any owner vault or unified keychain trait.
#[derive(Debug, Clone)]
pub struct HotKeychain {
    dir: PathBuf,
    readonly: bool,
}

impl HotKeychain {
    /// Opens `<state_dir>/keys` (creating a `0700` private directory if needed) for hot keys.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let dir = state_dir.join("keys");
        ensure_private_dir(&dir)?;
        Ok(Self {
            dir,
            readonly: false,
        })
    }

    /// Opens a read-only view of `<state_dir>/keys` for hot keys without creating directories.
    pub fn open_readonly(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("keys"),
            readonly: true,
        }
    }

    /// Returns the active storage backend identifier (`"windows-dpapi"` on Windows,
    /// `"local-file"` elsewhere).
    pub const fn backend_name(&self) -> &'static str {
        hot_key_backend_name()
    }

    /// Returns `true` when this hot keychain handle was opened read-only.
    pub const fn is_readonly(&self) -> bool {
        self.readonly
    }

    fn slot_path(&self, slot: &HotKeySlot) -> PathBuf {
        self.dir.join(format!("{}.key", slot.slot_id()))
    }

    fn write_raw_slot(&self, slot: &HotKeySlot, policy: KeySyncPolicy, bytes: &[u8]) -> Result<()> {
        if policy != KeySyncPolicy::ThisDeviceOnlyNonSynchronizable {
            return Err(CliError::Config(
                "refusing syncable keychain policy".to_owned(),
            ));
        }
        ensure_private_dir(&self.dir)?;
        atomic_write_private(&self.slot_path(slot), bytes)
    }

    fn read_raw_slot(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        read_private_file_bounded_readonly(&self.slot_path(slot), MAX_KEYCHAIN_SECRET_FILE_BYTES)
    }
}

impl HotKeychainStore for HotKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        #[cfg(not(windows))]
        {
            self.write_raw_slot(slot, policy, secret)
        }
        #[cfg(windows)]
        {
            if policy != KeySyncPolicy::ThisDeviceOnlyNonSynchronizable {
                return Err(CliError::Config(
                    "refusing syncable keychain policy".to_owned(),
                ));
            }
            let slot_id = slot.slot_id();
            let entropy = hogman_win_proc::build_dpapi_entropy(
                crate::dev_guard::BUILD_CHANNEL_TAG,
                &slot_id,
            )
            .map_err(|err| {
                CliError::Config(format!(
                    "failed building Windows DPAPI entropy for hot key slot '{slot_id}': {err}"
                ))
            })?;
            let ct = hogman_win_proc::dpapi_protect(secret, &entropy).map_err(|err| {
                CliError::Config(format!(
                    "failed protecting hot key slot '{slot_id}' with Windows DPAPI: {err}"
                ))
            })?;
            let total_len = HGDP1_HOT_KEY_MAGIC.len().saturating_add(ct.len());
            if total_len > MAX_KEYCHAIN_SECRET_FILE_BYTES {
                return Err(CliError::Config(format!(
                    "Windows DPAPI envelope for hot key slot '{slot_id}' ({total_len} bytes) exceeds {MAX_KEYCHAIN_SECRET_FILE_BYTES}-byte limit"
                )));
            }
            let mut framed = Vec::with_capacity(total_len);
            framed.extend_from_slice(HGDP1_HOT_KEY_MAGIC);
            framed.extend_from_slice(&ct);
            self.write_raw_slot(slot, policy, &framed)
        }
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        #[cfg(not(windows))]
        {
            self.read_raw_slot(slot)
        }
        #[cfg(windows)]
        {
            let Some(raw) = self.read_raw_slot(slot)? else {
                return Ok(None);
            };
            let slot_id = slot.slot_id();
            if let Some(ct) = raw.strip_prefix(HGDP1_HOT_KEY_MAGIC) {
                // Corrupt/empty HGDP1 envelopes MUST ALWAYS fail closed — never fall through to
                // legacy plaintext migration!
                if ct.is_empty() {
                    return Err(CliError::Config(format!(
                        "corrupt Windows DPAPI hot key slot '{slot_id}': empty ciphertext payload"
                    )));
                }
                let entropy = hogman_win_proc::build_dpapi_entropy(
                    crate::dev_guard::BUILD_CHANNEL_TAG,
                    &slot_id,
                )
                .map_err(|err| {
                    CliError::Config(format!(
                        "failed building Windows DPAPI entropy for hot key slot '{slot_id}': {err}"
                    ))
                })?;
                let plaintext = hogman_win_proc::dpapi_unprotect(ct, &entropy).map_err(|err| {
                    CliError::Config(format!(
                        "failed decrypting hot key slot '{slot_id}' with Windows DPAPI: {err}"
                    ))
                })?;
                return Ok(Some(plaintext));
            }

            // Strictly validate exact per-slot legacy raw format before allowing readonly load or
            // one-time migration (`#6075`, `#6078`). Any unrecognized/corrupt bytes fail closed.
            validate_legacy_hot_key_format(slot, &raw)?;

            if self.readonly {
                // Readonly HotKeychain: never mutate disk or touch temp files.
                return Ok(Some(raw));
            }

            // Crash-safe, lock-free one-time migration to Windows DPAPI (`HGDP1`):
            // discard any stray temp files from an interrupted earlier run, seal with DPAPI,
            // atomically replace `<slot_id>.key`, then re-read + decrypt + constant-time verify.
            cleanup_stray_slot_temp_files(&self.dir, slot)?;

            let entropy = hogman_win_proc::build_dpapi_entropy(
                crate::dev_guard::BUILD_CHANNEL_TAG,
                &slot_id,
            )
            .map_err(|err| {
                CliError::Config(format!(
                    "failed building Windows DPAPI entropy for hot key slot '{slot_id}': {err}"
                ))
            })?;
            let ct = hogman_win_proc::dpapi_protect(&raw, &entropy).map_err(|err| {
                CliError::Config(format!(
                    "failed protecting legacy hot key slot '{slot_id}' with Windows DPAPI during migration: {err}"
                ))
            })?;
            let total_len = HGDP1_HOT_KEY_MAGIC.len().saturating_add(ct.len());
            if total_len > MAX_KEYCHAIN_SECRET_FILE_BYTES {
                return Err(CliError::Config(format!(
                    "Windows DPAPI envelope for migrated hot key slot '{slot_id}' ({total_len} bytes) exceeds {MAX_KEYCHAIN_SECRET_FILE_BYTES}-byte limit"
                )));
            }
            let mut framed = Vec::with_capacity(total_len);
            framed.extend_from_slice(HGDP1_HOT_KEY_MAGIC);
            framed.extend_from_slice(&ct);

            self.write_raw_slot(
                slot,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                &framed,
            )?;

            let reread = self.read_raw_slot(slot)?.ok_or_else(|| {
                CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' disappeared on verification re-read"
                ))
            })?;
            let reread_ct = reread.strip_prefix(HGDP1_HOT_KEY_MAGIC).ok_or_else(|| {
                CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' missing HGDP1 header on verification re-read"
                ))
            })?;
            if reread_ct.is_empty() {
                return Err(CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' had empty ciphertext on verification re-read"
                )));
            }
            let verified_plaintext =
                hogman_win_proc::dpapi_unprotect(reread_ct, &entropy).map_err(|err| {
                    CliError::Config(format!(
                        "failed verifying migrated Windows DPAPI hot key slot '{slot_id}': {err}"
                    ))
                })?;
            let matches = verified_plaintext.len() == raw.len()
                && bool::from(verified_plaintext.as_slice().ct_eq(raw.as_slice()));
            drop(raw);
            if !matches {
                return Err(CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' failed byte-for-byte verification"
                )));
            }
            tracing::info!(
                slot_id = %slot_id,
                "migrated legacy Windows hot key slot to DPAPI (HGDP1)"
            );
            Ok(Some(verified_plaintext))
        }
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        wipe_and_remove_private_file(&self.slot_path(slot))
    }
}

/// Centralized factory opening the hot daemon/device keychain for `state_dir`.
///
/// The returned [`HotKeychain`] implements ONLY [`HotKeychainStore`] and cannot access any
/// `sk_owner` or `owner_dk` slot at compile time.
pub fn open_hot_keychain(state_dir: &Path) -> Result<HotKeychain> {
    HotKeychain::open(state_dir)
}

/// Centralized factory opening a read-only hot daemon/device keychain view for `state_dir`.
pub fn open_hot_keychain_readonly(state_dir: &Path) -> HotKeychain {
    HotKeychain::open_readonly(state_dir)
}
