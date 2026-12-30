//! Hot-only local client state store, Quarantined revocation handling, exact-byte pending
//! signed-op retry persistence, PO Box local persistence, wake store, and non-syncable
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
mod wakes;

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
pub use fs_security::{
    acquire_state_lock_exclusive, acquire_state_lock_shared, atomic_write_private,
    atomic_write_public_utf8, ensure_private_dir, read_private_file_bounded_readonly,
    read_regular_file_nofollow_bounded_optional, read_regular_file_owner_nofollow_bounded_optional,
    read_strict_owner_file_optional, wipe_and_remove_private_file,
};
pub(crate) use fs_security::rename_replace_atomic;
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
    AGENT_RESULT_ENVELOPE_VERSION, AGENT_RESULT_TTL_SECS, AgentResultEnvelope, AgentResultMeta,
    InboxBatchCommitOutcome, InboxEntry, InboxKind, MAX_AGENT_RESULT_APP_LEN,
    MAX_AGENT_RESULT_CONTENT_TYPE_LEN, MAX_AGENT_RESULT_JSON_DEPTH, MAX_AGENT_RESULTS,
    MAX_AGENT_RESULTS_TOTAL_BYTES, MAX_INBOX_ENTRIES, MAX_REPLAY_PER_PEN, MAX_REPLAY_PER_SENDER,
    MAX_SEALED_SECRETS, POBOX_REPLAY_RETENTION_SECS, PendingInboxMessage, PoboxDoorIndexEntry,
    PoboxReplayCache, ProjectedAgentResult, SealedSecretIndexEntry, SentDmEntry, StoredDoorSecret,
    advance_shout_cursor, append_inbox_entries, append_sent_dm_entry, delete_agent_result,
    delete_door_secret, delete_sealed_secret, get_last_direct_poll_unix_readonly, get_shout_cursor,
    list_agent_results, list_agent_results_filtered, list_door_index, list_inbox_entries,
    list_inbox_entries_in_dir, list_sealed_secrets, list_sealed_secrets_in_dir,
    list_sent_dm_entries, load_agent_result_bytes, load_agent_result_bytes_in_dir,
    load_door_secret, project_agent_result, read_sealed_secret,
    record_and_append_inbox_batch_atomic, record_and_store_agent_result_atomic,
    record_and_store_sealed_secret_atomic, record_last_direct_poll_unix_atomic,
    reset_clock_watermark, save_door_secret, save_door_secret_for_pen,
    sealed_secret_size_bytes_metadata_only, store_agent_result, store_sealed_secret,
    sweep_expired_agent_results, sweep_expired_door_keys, sweep_expired_sealed_secrets,
    validate_agent_result_app, validate_agent_result_content_type, validate_json_nesting_depth,
    wipe_pen_pobox_doors_locked,
};
pub use storage::{ClientStore, InMemoryHotKeychain};
pub use types::{
    AutoRenewAuditEntry, AutoRenewGrantRecord, AutoRenewScope, DEFAULT_AUTO_RENEW_TTL_DAYS,
    ENCODED_HYBRID_KEM_KEYPAIR_LEN, HotKeySlot, HotKeychainStore, KeySyncPolicy,
    MAX_AUTO_RENEW_AUDIT_ENTRIES, MAX_PENDING_NOTICES, PENDING_MEMBER_RESTORE_TTL_SECS,
    PenClientRecord, PenLifecycleStatus, PendingMemberRestore, PendingNotice, PendingSignedOp,
    assert_owner_transport_key_separation, canonical_share_scope_key, decode_hybrid_kem_keypair,
    encode_hybrid_kem_keypair, is_loopback_control_plane_host, validate_control_plane_url,
};
pub use wakes::{
    LocalManualWakeInput, MAX_PUBLISHED_WAKERS_PER_PEN, MAX_WAKE_BINDINGS_PER_PEN,
    MAX_WAKES_FILE_BYTES, PenWakesFile, PenWakesSummary, PublishedWakerRecord,
    RevokedPublishedWaker, WAKE_CIRCUIT_BREAKER_4XX_THRESHOLD,
    WAKE_CIRCUIT_BREAKER_TRANSIENT_THRESHOLD, WAKE_RETRY_AFTER_DEFAULT_SECS,
    WAKE_RETRY_AFTER_MAX_SECS, WAKE_RETRY_AFTER_MIN_SECS, WAKES_FILE_VERSION,
    WakeAuthorityReconcileReport, WakeBindingRecord, WakeBindingSource, WakeBindingState,
    WakeBindingSummary, WakeErrorClass, WakeHookSecrets, WakeHttpOutcome, WakeIngestApplied,
    WakeIngestResult, WakeReservation, WakeResultRecorded, WakeSlotMode, WakeSlotRejection,
    WakeSlotReservation, allocate_next_publish_config_seq_atomic,
    detect_revoked_published_wakers_readonly, ingest_signed_wake_config_atomic,
    load_pen_wakes_readonly, load_pen_wakes_summary_readonly, pen_wakes_file_path,
    prune_revoked_published_wakers_atomic, purge_revoked_bot_wakes_locked,
    reconcile_wakes_with_authority_atomic, reconcile_wakes_with_authority_locked,
    record_published_waker_atomic, record_wake_result_atomic, remove_all_wake_bindings_atomic,
    remove_published_wakers_atomic, remove_wake_binding_atomic, reserve_wake_slot_atomic,
    reserve_wake_slot_with_authority_atomic, set_local_manual_wake_atomic,
    trust_wake_binding_atomic, wipe_pen_wakes_file_locked,
};
