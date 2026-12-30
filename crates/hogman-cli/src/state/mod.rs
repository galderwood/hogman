//! Local client state store, Quarantined revocation handling, exact-byte pending
//! signed-op retry persistence, and non-syncable OS Keychain abstraction.
//!
//! Contracts implemented (V2 Blueprint Section 4.1.3):
//! - `sk_owner` is strictly device-local, non-syncable OS Keychain material
//!   (`kSecAttrSynchronizable = false` / `ThisDeviceOnly` on Apple; non-roaming local
//!   DPAPI on Windows), strictly separate from hot per-pen HKDF `sk_transport`.
//! - Before POSTing any signed Layer-0 op to `hogman-registry`, the client persists the
//!   exact canonical CBOR bytes locally so retries are byte-identical.
//! - On `RevokeDevice(self)`, the client immediately disconnects, zeroes `GMK`, purges
//!   cached directory/WebView state, and enters [`PenLifecycleStatus::Quarantined`]
//!   *without* deleting its pen identity keypair or `pk_recovery` pin until explicit user
//!   removal — allowing seamless recovery after `RotateOwner`.

mod authority;
mod fs_security;
mod hgo1;
mod keychain;
mod pobox;
mod storage;
mod types;
mod wakes;

#[cfg(test)]
mod tests;

pub use authority::{ValidatedAuthorityCache, load_authority_state_from_file_with_pin};
pub(crate) use authority::load_authority_state_from_user_file_with_pin;
#[cfg(unix)]
pub use fs_security::PrivateFileStamp;
pub(crate) use fs_security::{
    acquire_state_lock_exclusive, acquire_state_lock_shared, atomic_write_private,
    atomic_write_public_utf8, ensure_private_dir, read_private_file_bounded_readonly,
    read_regular_file_nofollow_bounded_optional, read_regular_file_owner_nofollow_bounded_optional,
    wipe_and_remove_private_file,
};
#[cfg(unix)]
pub(crate) use fs_security::{unix_o_directory, unix_o_nofollow, unix_o_nonblock};
pub use pobox::{
    AGENT_RESULT_ENVELOPE_VERSION, AGENT_RESULT_TTL_SECS, AgentResultEnvelope, AgentResultMeta,
    InboxEntry, InboxKind, MAX_AGENT_RESULT_APP_LEN, MAX_AGENT_RESULT_CONTENT_TYPE_LEN,
    MAX_AGENT_RESULT_JSON_DEPTH, MAX_AGENT_RESULTS, MAX_AGENT_RESULTS_TOTAL_BYTES,
    MAX_INBOX_ENTRIES, MAX_REPLAY_PER_PEN, MAX_REPLAY_PER_SENDER, MAX_SEALED_SECRETS,
    POBOX_REPLAY_RETENTION_SECS, PoboxDoorIndexEntry, PoboxReplayCache, ProjectedAgentResult,
    SealedSecretIndexEntry, SentDmEntry, StoredDoorSecret, advance_shout_cursor,
    append_inbox_entries, append_sent_dm_entry, delete_agent_result, delete_door_secret,
    delete_sealed_secret, get_last_direct_poll_unix_readonly, get_shout_cursor,
    list_agent_results, list_agent_results_filtered, list_door_index, list_inbox_entries,
    list_inbox_entries_in_dir, list_sealed_secrets, list_sealed_secrets_in_dir,
    list_sent_dm_entries, load_agent_result_bytes, load_agent_result_bytes_in_dir,
    load_door_secret, project_agent_result, read_sealed_secret,
    record_last_direct_poll_unix_atomic, reset_clock_watermark, save_door_secret, sealed_secret_size_bytes_metadata_only,
    store_agent_result, store_sealed_secret, sweep_expired_agent_results, sweep_expired_door_keys,
    sweep_expired_sealed_secrets, validate_agent_result_app, validate_agent_result_content_type,
    validate_json_nesting_depth, wipe_pen_pobox_doors_locked,
};
pub(crate) use pobox::{
    PendingInboxMessage, record_and_append_inbox_batch_atomic,
    record_and_store_agent_result_atomic, record_and_store_sealed_secret_atomic,
    save_door_secret_for_pen,
};
pub use hgo1::{
    DEFAULT_ARGON2_LANES, DEFAULT_ARGON2_MEM_KIB, DEFAULT_ARGON2_TIME_COST, HGO1_VERSION,
    Hgo1BundleKind, Hgo1Header, Hgo1KdfParams, Hgo1Provider, Hgo1PublicMeta,
    MAX_ARGON2_LANES, MAX_ARGON2_MEM_KIB, MAX_ARGON2_TIME_COST, MAX_HGO1_CIPHERTEXT_BYTES,
    MAX_OWNER_PASSWORD_BYTES, MIN_ARGON2_LANES, MIN_ARGON2_MEM_KIB, MIN_ARGON2_TIME_COST,
    MIN_HGO1_CIPHERTEXT_BYTES, MIN_OWNER_PASSWORD_CHARS, UnlockedPendingOwnerKeys,
    parse_hgo1_header, seal_active_hgo1_bundle, seal_pending_hgo1_bundle,
    strip_single_trailing_newline, unseal_active_hgo1_bundle, unseal_pending_hgo1_bundle,
    validate_new_owner_password, validate_unlock_owner_password,
};
#[cfg(test)]
pub(crate) use keychain::{
    inspect_owner_state_from_owner_slots, try_load_unattended_from_owner_slots,
};
#[cfg(any(windows, test))]
#[allow(unused_imports)]
pub(crate) use keychain::{
    STRAY_SLOT_TEMP_MIN_AGE, cleanup_stray_slot_temp_files,
    cleanup_stray_slot_temp_files_older_than, parse_hot_key_slot_filename,
    validate_legacy_hot_key_format,
};
pub use keychain::{
    DeviceKeychains, HGDP1_HOT_KEY_MAGIC, HGO1_VAULT_MAGIC, HotKeychain,
    OWNER_UNLOCK_ABSOLUTE_CAP, OWNER_UNLOCK_IDLE_TIMEOUT, OwnerCustodyKind, OwnerKeyAccess,
    OwnerKeyVault, OwnerKeyVaultStore, OwnerUnlockCache, OwnerVaultInspection,
    SessionDeviceKeychains, StagedOwnerKemSlotInfo, StagedOwnerKeySlotInfo, UnlockedOwnerKeys,
    hot_key_backend_name, open_device_keychains, open_hot_keychain, open_hot_keychain_readonly,
    open_owner_vault, open_owner_vault_readonly, open_session_keychains,
    owner_store_has_local_custody, pen_has_local_owner_custody,
};
pub use storage::{ClientStore, InMemoryKeychain, LocalFileKeychain};
pub use types::{
    AutoRenewAuditEntry, AutoRenewGrantRecord, AutoRenewScope, ENCODED_HYBRID_KEM_KEYPAIR_LEN,
    HotKeySlot, HotKeychainStore, KeyKind, KeySyncPolicy, KeychainSlot, KeychainStore,
    MAX_AUTO_RENEW_AUDIT_ENTRIES, MAX_PENDING_NOTICES, OwnerKeySlot,
    PENDING_MEMBER_RESTORE_TTL_SECS, PenClientRecord, PenLifecycleStatus, PendingMemberRestore,
    PendingNotice, PendingSignedOp, assert_owner_transport_key_separation,
    canonical_share_scope_key, decode_hybrid_kem_keypair, encode_hybrid_kem_keypair,
    is_loopback_control_plane_host, validate_control_plane_url,
};
pub use wakes::{
    LocalManualWakeInput, MAX_PUBLISHED_WAKERS_PER_PEN, MAX_WAKE_BINDINGS_PER_PEN,
    MAX_WAKES_FILE_BYTES, PenWakesFile, PenWakesSummary, PublishedWakerRecord,
    RevokedPublishedWaker, WAKE_CIRCUIT_BREAKER_4XX_THRESHOLD,
    WAKE_CIRCUIT_BREAKER_TRANSIENT_THRESHOLD, WAKES_FILE_VERSION, WakeAuthorityReconcileReport,
    WakeBindingRecord, WakeBindingSource, WakeBindingState, WakeBindingSummary, WakeHookSecrets,
    WakeIngestApplied, WakeIngestResult, WakeReservation, WakeResultRecorded, WakeSlotMode,
    WakeSlotRejection, WakeSlotReservation, allocate_next_publish_config_seq_atomic,
    detect_revoked_published_wakers_readonly, ingest_signed_wake_config_atomic,
    load_pen_wakes_readonly, load_pen_wakes_summary_readonly, pen_wakes_file_path,
    prune_revoked_published_wakers_atomic, reconcile_wakes_with_authority_atomic,
    record_published_waker_atomic, record_wake_result_atomic, remove_all_wake_bindings_atomic,
    remove_published_wakers_atomic, remove_wake_binding_atomic, reserve_wake_slot_atomic,
    reserve_wake_slot_with_authority_atomic, set_local_manual_wake_atomic,
    trust_wake_binding_atomic,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use wakes::purge_revoked_bot_wakes_locked;
pub(crate) use wakes::{reconcile_wakes_with_authority_locked, wipe_pen_wakes_file_locked};
