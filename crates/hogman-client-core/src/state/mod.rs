//! Hot-only local client state store, Quarantined revocation handling, exact-byte pending
//! signed-op retry persistence, PO Box local persistence, and non-syncable
//! hot daemon/device keychain ([`HotKeychain`]).
//!
//! Strictly excludes cold `sk_owner` custody, `HGO1` vaults, `OwnerKeyVault`, `KeychainStore`,
//! `LocalFileKeychain`, and `argon2` (`RT-15` / `#5608`); those live in `hogman-owner-keys`.

mod authority;
mod fs_security;
mod hot_keychain;
mod pobox;
mod storage;
mod types;

#[cfg(test)]
mod tests;

pub use authority::{
    ValidatedAuthorityCache, load_authority_state_from_file_with_pin,
    load_authority_state_from_user_file_with_pin,
};
#[cfg(unix)]
pub use fs_security::{
    PrivateFileStamp, read_private_file_bounded_readonly_with_stamp, unix_o_directory,
    unix_o_nofollow, unix_o_nonblock,
};
#[cfg(windows)]
pub use fs_security::{
    apply_windows_owner_only_dacl, apply_windows_owner_only_dacl_file,
    verify_windows_owner_only_dacl, verify_windows_private_owner,
};
pub use fs_security::{
    VerifiedPrivateDir, acquire_state_lock_exclusive, acquire_state_lock_shared,
    atomic_write_private, atomic_write_private_strict_in_dir, atomic_write_private_user_path,
    atomic_write_public_utf8, atomic_write_verified_file, cleanup_retired_agent_results_dir,
    cleanup_retired_agent_results_dir_in_pobox_dir, cleanup_retired_sealed_secrets_dir,
    cleanup_retired_sealed_secrets_dir_in_pobox_dir, cleanup_retired_wakes_file,
    cleanup_retired_wakes_file_in_pen_dir, create_dir_all_with_mode, current_uid,
    ensure_private_dir,
    is_symlink_or_reparse_point, open_validated_folder_file, open_verified_owner_0600_file,
    read_private_file_bounded_readonly, read_private_file_strict_with_dir_pin,
    read_regular_file_nofollow_bounded_optional, read_regular_file_nofollow_bounded_zeroizing,
    read_regular_file_owner_nofollow_bounded_optional, read_strict_owner_file_optional,
    remove_verified_regular_file, tighten_existing_private_subdir_best_effort,
    verify_existing_owner_dir_nofollow, verify_optional_regular_owner_file,
    verify_or_create_private_dir_strict, verify_regular_target_owner_nofollow,
    wipe_and_remove_private_file, write_private_file_exclusive,
};
#[cfg(any(windows, test))]
pub use hot_keychain::{
    STRAY_SLOT_TEMP_MIN_AGE, cleanup_stray_slot_temp_files,
    cleanup_stray_slot_temp_files_older_than, parse_hot_key_slot_filename,
    validate_legacy_hot_key_format,
};
pub use hot_keychain::{
    HGDP1_HOT_KEY_MAGIC, HotKeychain, MAX_KEYCHAIN_SECRET_FILE_BYTES, hot_key_backend_name,
    open_hot_keychain, open_hot_keychain_readonly,
};
pub use pobox::{
    BoundedJsonStore, ENVELOPE_TTL_SECS, EnvelopeBatchCommitOutcome, EnvelopeLane, EnvelopeMeta,
    EnvelopeStoreCursors, LegacyPoboxMigrationOutcome, MAX_ENVELOPE_ENTRIES,
    MAX_ENVELOPE_INDEX_BYTES, MAX_ENVELOPE_TOTAL_BYTES, MAX_REPLAY_PER_PEN, MAX_REPLAY_PER_SENDER,
    MAX_SENT_ENVELOPE_ENTRIES, POBOX_REPLAY_RETENTION_SECS, ParsedEnvelopeCursor, PendingEnvelope,
    PoboxDoorIndexEntry, PoboxEnvelopeStore, PoboxReplayCache, SentEnvelopeMeta, StoredDoorSecret,
    delete_door_secret, list_door_index, load_door_secret, parse_envelope_cursor,
    reset_clock_watermark, save_door_secret, save_door_secret_for_pen, sweep_expired_door_keys,
    wipe_pen_pobox_doors_locked,
};
pub use storage::{ClientStore, InMemoryHotKeychain};
pub use types::{
    ENCODED_HYBRID_KEM_KEYPAIR_LEN, HotKeySlot, HotKeychainStore, KeySyncPolicy,
    MAX_PENDING_NOTICES, PENDING_MEMBER_RESTORE_TTL_SECS, PenClientRecord, PenLifecycleStatus,
    PendingMemberRestore, PendingNotice, PendingSignedOp, assert_owner_transport_key_separation,
    canonical_share_scope_key, decode_hybrid_kem_keypair, encode_hybrid_kem_keypair,
    is_loopback_control_plane_host, validate_control_plane_url,
};
