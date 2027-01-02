//! Reusable Hogman V2 pen, membership, directory, sync, and host share
//! operations shared between the `hogman` CLI, `DaemonRuntime`, and `hogman vt100`.

mod admin_workflows;
pub mod admission {
    pub use hogman_client_core::signup_client::*;
}
mod cert_grants;
mod cert_status;
mod directory;
mod membership;
mod owner_vault_ops;
mod pen_genesis;
mod pen_lifecycle;
mod pen_wipe;
pub mod pobox;
pub mod pobox_door;
mod recovery;
mod resolve;
mod server;
mod share_resolve;
mod status;
mod sync;
mod sync_reconstruct;

#[cfg(test)]
mod phase_b1_tests;
#[cfg(test)]
mod recovery_d134_tests;
#[cfg(test)]
mod tests;

use anyhow::{Context, bail};
use url::Url;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair,
    compute_key_commit, compute_owner_ek_hash,
};

use crate::state::{
    ClientStore, HotKeySlot, HotKeychainStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore,
    PenClientRecord, decode_hybrid_kem_keypair, encode_hybrid_kem_keypair,
    validate_control_plane_url,
};

pub use admin_workflows::{
    DirectSendTarget, OwnerVaultUnlockError, PenInboxSyncOutcome, SendDirectForPenOutcome,
    SendDmForPenOutcome, SendShoutForPenOutcome, check_authority_state_mutable,
    check_pen_record_mutable, kick_device_for_pen, kick_member_for_pen, send_direct_for_pen,
    send_dm_for_pen, send_shout_app_for_pen, send_shout_for_pen, sync_pen_inbox,
    sync_pen_inbox_envelopes, unlock_owner_vault_into_cache,
};
pub use cert_grants::{
    IssueCertGrantOutcome, IssueGrantTargetPreview, LegacyCertGrantMigrationOutcome,
    RevokeCertGrantOutcome, hosts_needing_legacy_cert_grant_migration, issue_cert_grant,
    migrate_legacy_finite_cert_grants_best_effort, prepare_issue_grant_target, revoke_cert_grant,
};
pub use cert_status::{
    CERT_STATUS_FALLBACK_ERROR_MESSAGE, CERT_STATUS_FILE_VERSION, CertStatusFile,
    MAX_CERT_STATUS_ERROR_CHARS, MAX_CERT_STATUS_FILE_BYTES, ShareCertStatus,
    compute_retry_wait_minutes, default_cert_status_path, load_cert_status_file_optional,
    poll_share_cert_status, sanitize_cert_status_error, sanitize_rate_limit_scope,
};
pub use directory::{
    AddShareOutcome, AssignShareOutcome, CancelRestoreMemberOutcome, ExistingMemberHostSummary,
    HydratedDirectory, ListedShare, PublishDirectoryOutcome, RemoveShareOutcome,
    RenameMemberOutcome, RestoreMemberOutcome, RestoreMemberPlan, SetPenPolicyOutcome,
    SetPenRelaysOutcome, add_share, assign_share, cancel_restore_member,
    generate_nonzero_member_id, generate_unique_member_id, list_shares, load_or_hydrate_directory,
    plan_restore_member, publish_directory, reconcile_retired_handles_with_state, remove_share,
    rename_member, restore_member, set_pen_members_can_host, set_pen_relays,
};
pub use hogman_client_core::dev_guard::DEFAULT_ACME_NS1_URL;
pub use hogman_client_core::share_query::default_shares_file_path;
pub use membership::{
    KickDeviceOutcome, KickResolution, KickRiskAssessment, KickTargetSpec, PreparedKickState,
    format_device_fingerprint, is_owner_handle_candidate, kick_device, kick_devices,
    kick_devices_checked, narrow_kick_candidates, parse_kick_target,
    prepare_kick_state_with_owner_info, resolve_kick_target,
};
pub use owner_vault_ops::{
    KeyLockOutcome, KeyPasswdOutcome, UnlockedSealedTarget, collect_owner_vault_gids,
    commit_rotated_vault_passwords, lock_pens_with_password,
    rotate_vault_passwords_with_passwords, unlock_all_sealed_targets,
    unlock_pen_to_plaintext_file_with_password,
};
pub use pen_genesis::{
    GenesisKeyDraft, PenAdmissionInput, PenGenesisParams, PreparedPenGenesis, PublishedPenGenesis,
    RegisterLocalPenOutcome, commit_local_pen_genesis, issue_founding_host_grant,
    lifecycle_status_label, prepare_pen_genesis, publish_pen_genesis_to_registry,
    register_local_pen, validate_genesis_relays,
};
pub use pen_lifecycle::ensure_not_pen_owner_for_leave;
pub use server::device_name_matches_query;
pub use pen_lifecycle::{
    ActiveSubscriptionBlocked, CancelDeleteOutcome, LeavePenOutcome, PenDeleteOutcome,
    PenDeleteSummary, execute_leave_pen_core, execute_pen_cancel_delete, execute_pen_delete,
    inspect_pen_for_delete,
};
pub use pen_wipe::{LocalPenWipeReport, wipe_pen_local_state_core};
#[cfg(test)]
pub use recovery::execute_recover_rotate_owner_phase1_only;
pub use recovery::{
    BlankMachineEnrollConfig, RecoverRotateOwnerOutcome, RecoverRotateOwnerPlan,
    RecoveryDeviceRiskFlag, RecoveryDeviceSummary, RecoveryExecuteOptions,
    RecoveryPostRepublishContext, RecoveryRevocationPolicy, ReissuedHostGrant, StagedRecoveryState,
    clear_staged_recovery, execute_recover_rotate_owner_core,
    execute_recover_rotate_owner_with_options_core,
    execute_recover_rotate_owner_with_options_no_republish, load_staged_recovery,
    mint_freshness_attestation_for_state, plan_blank_machine_recovery, plan_recover_rotate_owner,
    plan_recover_rotate_owner_with_options, recover_rotate_owner_core, resume_staged_recovery_core,
    resume_staged_recovery_no_republish, sign_rotate_owner_cutover_artifacts,
    sign_rotate_recovery_freshness,
};
pub use resolve::{
    PenTarget, ResolveDeviceOpts, ResolvedDeviceCandidate, ResolvedDeviceMatch, ResolvedPenPeer,
    active_devices_for_handle, parse_pen_target, resolve_host_device_selector,
    resolve_pen_peer_selector, resolve_single_device, resolve_target_devices,
    verify_pen_active_and_load_state,
};
pub use server::{
    ServerDeviceCandidate, ServerDisableOutcome, ServerEnableOutcome, ServerTargetResolution,
    format_short_device_fingerprint, prepare_server_target_candidates, server_disable,
    server_enable,
};
pub use share_resolve::{
    ResolvedConnectService, ResolvedConnectTarget, ResolvedShareRoute, ResolvedStreamService,
    ShareSlugConflict, apply_fetched_host_shares_and_pins, detect_share_slug_conflicts,
    has_active_cert_grant_for_scope, host_add_seq, list_effective_shares,
    resolve_connect_target_with_tofu, resolve_effective_connect_services,
    resolve_effective_pen_shares, resolve_effective_stream_services, update_share_host_pin,
    update_stream_host_pin,
};
pub use status::{
    DeviceStatusSummary, LocalStatusSnapshot, MemberStatusSummary, PenStatusSnapshot,
    PendingNoticeStatusSummary, RetiredHandleStatusSummary, ShareStatusSummary,
    build_local_status_snapshot, build_pen_status_snapshot, check_local_owner_readonly,
    collect_pen_shares_readonly, resolve_pen_owner_info,
};
pub use sync::{
    FetchedActivePenSync, FetchedPenSync, NEWER_FORMAT_UPGRADE_MSG, NewMemberDeviceNotice,
    PHASE_B_IDENTITY_UPGRADE_MSG, PreparedPenSync, SyncPenOutcome, apply_pen_sync_result,
    decrypt_latest_directory, fetch_pen_sync_network,
    fetch_pen_sync_network_with_owner_fallback, is_canonical_cbor_error,
    load_or_unwrap_verified_pen_gmk, log_sync_pending_notices_warn,
    map_canonical_cbor_upgrade_error, prepare_pen_sync, prepare_pen_sync_with_cache,
    sync_authority_state_from_registry, sync_authority_state_from_registry_with_local,
    sync_owner_log_or_local, sync_pen_once_core, sync_pen_once_with_state,
};

pub use hogman_client_core::{canonical_relay_url_str, unix_now_secs};

/// Returns `true` when `registry_url` points at the default Hogman registry for this build
/// (`https://registry.hogman.network` in prod; `https://registry.dev.hogman-test.jp.net` under
/// `--features dev-client`).
pub fn is_default_prod_registry(registry_url: &Url) -> bool {
    let expected_host = if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        "registry.dev.hogman-test.jp.net"
    } else {
        "registry.hogman.network"
    };

    registry_url.scheme() == "https"
        && registry_url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(expected_host))
        && registry_url.port().is_none()
}

/// Resolves the default ACME `ns1` URL used during automatic embedded hosting initialization:
/// uses [`DEFAULT_ACME_NS1_URL`] only for the default production registry, keeping custom/HTTP
/// test registries ACME-free unless configured explicitly.
pub fn default_acme_ns1_for_auto_init(
    registry_url: &Url,
    allow_insecure_http: bool,
) -> Option<Url> {
    if !allow_insecure_http && is_default_prod_registry(registry_url) {
        Url::parse(DEFAULT_ACME_NS1_URL).ok()
    } else {
        None
    }
}

/// Resolves a locally pinned pen by either 64-hex `GroupId` or `pen_slug`.
pub fn resolve_pen<'a>(
    store: &'a ClientStore,
    pen_or_group_id: &str,
) -> anyhow::Result<&'a PenClientRecord> {
    if let Ok(gid) = GroupId::from_hex(pen_or_group_id)
        && let Some(rec) = store.get_pen(&gid)
    {
        return Ok(rec);
    }
    store
        .find_by_slug(pen_or_group_id)
        .ok_or_else(|| anyhow::anyhow!("pen '{pen_or_group_id}' not found in local state"))
}

/// Persists this pen's active cold non-syncable `sk_owner` signing key into `keychain`.
pub fn store_owner_secret_key(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    sk: &Ed25519SecretKey,
) -> anyhow::Result<()> {
    keychain.store_owner_secret(
        &OwnerKeySlot::OwnerSigningKey(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        sk.as_bytes(),
    )?;
    Ok(())
}

/// Loads this pen's cold non-syncable `sk_owner` signing key from `keychain`.
pub fn load_owner_secret_key_opt(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<Option<Ed25519SecretKey>> {
    let Some(raw) = keychain.load_owner_secret(&OwnerKeySlot::OwnerSigningKey(group_id))? else {
        return Ok(None);
    };
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt owner key length in local keychain"))?;
    Ok(Some(Ed25519SecretKey::from_bytes(arr)))
}

pub fn load_owner_secret_key(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<Ed25519SecretKey> {
    let raw = keychain
        .load_owner_secret(&OwnerKeySlot::OwnerSigningKey(group_id))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "owner key not found on this device for pen {}; run this command on your owner device (or recover ownership with `hogman pen recover`)",
                group_id.to_hex()
            )
        })?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt owner key length in local keychain"))?;
    Ok(Ed25519SecretKey::from_bytes(arr))
}

/// Persists this pen Owner's strictly device-local hybrid `X25519 + ML-KEM-768` KEM keypair
/// (`owner_dk` / `owner_ek`) into `keychain` (`0600`, non-syncable, zeroized on drop).
pub fn store_owner_kem_keypair(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    kem: &HybridKemKeyPair,
) -> anyhow::Result<()> {
    let encoded = encode_hybrid_kem_keypair(kem)?;
    keychain.store_owner_secret(
        &OwnerKeySlot::OwnerHybridKem(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &encoded,
    )?;
    Ok(())
}

/// Loads this pen Owner's device-local hybrid `X25519 + ML-KEM-768` KEM keypair from `keychain`,
/// returning `Ok(None)` when absent (e.g. non-owner device or legacy pre-v0.2.2 pen).
pub fn load_owner_kem_keypair_opt(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<Option<HybridKemKeyPair>> {
    let Some(raw) = keychain.load_owner_secret(&OwnerKeySlot::OwnerHybridKem(group_id))? else {
        return Ok(None);
    };
    Ok(Some(decode_hybrid_kem_keypair(&raw)?))
}

/// Loads this pen Owner's device-local hybrid `X25519 + ML-KEM-768` KEM keypair from `keychain`,
/// failing closed if missing.
pub fn load_owner_kem_keypair(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<HybridKemKeyPair> {
    load_owner_kem_keypair_opt(keychain, group_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "owner encryption key not found on this device for pen {}; run this command on your owner device (or recover ownership with `hogman pen recover`)",
            group_id.to_hex()
        )
    })
}

/// Persists a staged pending Owner hybrid KEM keypair (`pending_owner_kem_key`) together with its
/// 8-byte big-endian target `owner_epoch` prior to committing `CommitOwnerEk` or `RotateOwner`.
pub fn store_pending_owner_kem_keypair(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    target_epoch: u64,
    kem: &HybridKemKeyPair,
) -> anyhow::Result<()> {
    let encoded = encode_hybrid_kem_keypair(kem)?;
    let mut payload = zeroize::Zeroizing::new(Vec::with_capacity(8 + encoded.len()));
    payload.extend_from_slice(&target_epoch.to_be_bytes());
    payload.extend_from_slice(&encoded);
    keychain.store_owner_secret(
        &OwnerKeySlot::PendingOwnerHybridKem(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &payload,
    )?;
    Ok(())
}

/// Loads any staged pending Owner hybrid KEM keypair (`pending_owner_kem_key`) and its target
/// `owner_epoch`, if present.
pub fn load_pending_owner_kem_keypair_opt(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<Option<(u64, HybridKemKeyPair)>> {
    let Some(raw) = keychain.load_owner_secret(&OwnerKeySlot::PendingOwnerHybridKem(group_id))?
    else {
        return Ok(None);
    };
    if raw.len() < 8 {
        bail!("corrupt pending_owner_kem_key length in local keychain");
    }
    let epoch_bytes: [u8; 8] = raw[..8].try_into().expect("slice length checked >= 8");
    let target_epoch = u64::from_be_bytes(epoch_bytes);
    Ok(Some((target_epoch, decode_hybrid_kem_keypair(&raw[8..])?)))
}

/// Deletes any staged pending Owner hybrid KEM keypair slot.
pub fn delete_pending_owner_kem_keypair(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<()> {
    keychain.delete_owner_secret(&OwnerKeySlot::PendingOwnerHybridKem(group_id))?;
    Ok(())
}

/// Persists a staged pending Owner Ed25519 signing key together with its 8-byte big-endian
/// target `owner_epoch` prior to `RotateOwner` commit.
pub fn store_pending_owner_secret_key(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    target_epoch: u64,
    sk: &Ed25519SecretKey,
) -> anyhow::Result<()> {
    let mut payload = zeroize::Zeroizing::new([0u8; 40]);
    payload[..8].copy_from_slice(&target_epoch.to_be_bytes());
    payload[8..].copy_from_slice(sk.as_bytes());
    keychain.store_owner_secret(
        &OwnerKeySlot::PendingOwnerSigningKey(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        payload.as_slice(),
    )?;
    Ok(())
}

/// Loads any staged pending Owner Ed25519 signing key (`pending_owner_key`) and its target
/// `owner_epoch`, if present.
pub fn load_pending_owner_secret_key_opt(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<Option<(u64, Ed25519SecretKey)>> {
    let Some(raw) = keychain.load_owner_secret(&OwnerKeySlot::PendingOwnerSigningKey(group_id))?
    else {
        return Ok(None);
    };
    if raw.len() != 40 {
        bail!("corrupt pending_owner_key length in local keychain");
    }
    let epoch_bytes: [u8; 8] = raw[..8].try_into().expect("slice length checked == 40");
    let sk_bytes: [u8; 32] = raw[8..].try_into().expect("slice length checked == 40");
    Ok(Some((
        u64::from_be_bytes(epoch_bytes),
        Ed25519SecretKey::from_bytes(sk_bytes),
    )))
}

/// Deletes any staged pending Owner Ed25519 signing key slot.
pub fn delete_pending_owner_secret_key(
    keychain: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> anyhow::Result<()> {
    keychain.delete_owner_secret(&OwnerKeySlot::PendingOwnerSigningKey(group_id))?;
    Ok(())
}

/// Ensures an Owner-published [`DirectorySnapshot`] preserves or populates `owner_ek` matching
/// Layer-0 `state.owner_ek_hash()` whenever available on an Owner device.
pub fn ensure_owner_ek_on_directory(
    keychain: &dyn OwnerKeyVaultStore,
    state: &AuthorityState,
    snapshot: &mut DirectorySnapshot,
    fallback_dir: Option<&DirectorySnapshot>,
) -> anyhow::Result<()> {
    let expected_hash = state.owner_ek_hash();
    let matches_expected = |ek: &hogman_dag::HybridKemPublicKey| -> bool {
        let Ok(h) = compute_owner_ek_hash(ek) else {
            return false;
        };
        match expected_hash {
            Some(exp) => h == *exp,
            None => true,
        }
    };

    if let Some(ref existing) = snapshot.owner_ek
        && matches_expected(existing)
    {
        return Ok(());
    }

    if let Some(owner_kem) = load_owner_kem_keypair_opt(keychain, state.group_id())? {
        let owner_ek = owner_kem.public_key()?;
        if matches_expected(&owner_ek) {
            snapshot.owner_ek = Some(owner_ek);
            return Ok(());
        }
    }

    if let Some(fallback_ek) = fallback_dir.and_then(|d| d.owner_ek.as_ref())
        && matches_expected(fallback_ek)
    {
        snapshot.owner_ek = Some(fallback_ek.clone());
        return Ok(());
    }

    if expected_hash.is_some() {
        // Clear any stale/mismatched owner_ek from a previous epoch rather than publishing a wrong key.
        snapshot.owner_ek = None;
    }
    Ok(())
}

/// Persists this device's hybrid `X25519 + ML-KEM-768` keypair for `group_id` into `keychain`.
pub fn store_device_hybrid_kem(
    keychain: &dyn HotKeychainStore,
    group_id: GroupId,
    kem: &HybridKemKeyPair,
) -> anyhow::Result<()> {
    let encoded = encode_hybrid_kem_keypair(kem)?;
    keychain.store_hot_secret(
        &HotKeySlot::DeviceHybridKem(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &encoded,
    )?;
    Ok(())
}

/// Loads this device's hybrid `X25519 + ML-KEM-768` keypair for `group_id` from `keychain`,
/// returning `Ok(None)` strictly when the slot is absent (`NotFound`) and propagating keychain
/// I/O, permission, or decode errors (`SE-06`).
pub fn load_device_hybrid_kem_opt(
    keychain: &dyn HotKeychainStore,
    group_id: GroupId,
) -> anyhow::Result<Option<HybridKemKeyPair>> {
    let Some(raw) = keychain.load_hot_secret(&HotKeySlot::DeviceHybridKem(group_id))? else {
        return Ok(None);
    };
    Ok(Some(decode_hybrid_kem_keypair(&raw)?))
}

/// Loads this device's hybrid `X25519 + ML-KEM-768` keypair for `group_id` from `keychain`.
pub fn load_device_hybrid_kem(
    keychain: &dyn HotKeychainStore,
    group_id: GroupId,
) -> anyhow::Result<HybridKemKeyPair> {
    load_device_hybrid_kem_opt(keychain, group_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "device hybrid PQ KEM keypair not found in local keychain for pen {}",
            group_id.to_hex()
        )
    })
}

/// Persists a pen's 32-byte Group Metadata Key (`GMK`) into `keychain`.
pub fn store_pen_gmk(
    keychain: &dyn HotKeychainStore,
    group_id: GroupId,
    gmk: &Gmk,
) -> anyhow::Result<()> {
    keychain.store_hot_secret(
        &HotKeySlot::PenGmk(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        gmk.as_bytes(),
    )?;
    Ok(())
}

/// Loads a pen's persisted `GMK` from `keychain`, if present.
pub fn load_pen_gmk(
    keychain: &dyn HotKeychainStore,
    group_id: GroupId,
) -> anyhow::Result<Option<Gmk>> {
    let Some(raw) = keychain.load_hot_secret(&HotKeySlot::PenGmk(group_id))? else {
        return Ok(None);
    };
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt pen encryption key length in local keychain"))?;
    Ok(Some(Gmk::from_bytes(arr)))
}

/// Loads a pen's persisted `GMK` from `keychain` and verifies it matches `state.key_commit()`.
pub fn load_verified_pen_gmk(
    keychain: &dyn HotKeychainStore,
    state: &AuthorityState,
) -> anyhow::Result<Gmk> {
    let gmk = load_pen_gmk(keychain, state.group_id())?.ok_or_else(|| {
        anyhow::anyhow!(
            "pen encryption key not found locally for pen {}; run `hogman status --sync` first",
            state.group_id().to_hex()
        )
    })?;
    let commit = compute_key_commit(
        &state.group_id(),
        state.owner_epoch(),
        state.gmk_epoch(),
        &gmk,
    );
    if !commit.ct_eq(&state.key_commit()) {
        bail!(
            "local pen encryption key is out of date (owner epoch {}, key epoch {}); run `hogman status --sync`",
            state.owner_epoch(),
            state.gmk_epoch()
        );
    }
    Ok(gmk)
}

/// Strictly validates and deduplicates HTTPS DNS relay URLs for embedding inside an
/// owner-signed [`hogman_dag::DirectorySnapshot::allowed_relay_urls`] (`L4`, `D-56`).
///
/// Fails closed (zero silent drops or truncation) if `relays.len() > MAX_DIRECTORY_RELAY_URLS` (8),
/// if any URL fails [`hogman_dag::validate_relay_url`], or if duplicate URLs exist after
/// case/trailing-slash normalization.
pub fn collect_directory_relay_urls(relays: &[Url]) -> anyhow::Result<Vec<String>> {
    if relays.len() > hogman_dag::MAX_DIRECTORY_RELAY_URLS {
        bail!(
            "too many relay URLs: got {}, maximum allowed is {}",
            relays.len(),
            hogman_dag::MAX_DIRECTORY_RELAY_URLS
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(relays.len());
    for url in relays {
        let s = canonical_relay_url_str(url);
        hogman_dag::validate_relay_url(&s)
            .with_context(|| format!("invalid owner-signed relay URL {s:?}"))?;
        let norm = s.to_ascii_lowercase();
        let norm = norm.trim_end_matches('/').to_owned();
        if !seen.insert(norm) {
            bail!("duplicate relay URL {s:?}");
        }
        out.push(s);
    }
    Ok(out)
}

/// Prioritizes an advisory `pinned_relay_url` hint ONLY when it is already a member of the
/// validated `relays` slice; logs a warning and ignores any untrusted hint outside `relays` (`L4`).
pub fn apply_pinned_relay_hint(relays: &mut [Url], pinned_relay_url: &str) {
    let hint = pinned_relay_url.trim().trim_end_matches('/');
    if hint.is_empty() || relays.is_empty() {
        return;
    }
    if let Some(pos) = relays
        .iter()
        .position(|u| canonical_relay_url_str(u).trim_end_matches('/') == hint)
    {
        if pos > 0 {
            relays[..=pos].rotate_right(1);
        }
    } else {
        tracing::warn!(
            "ignoring unsigned registry pinned_relay_url not present in owner-signed allowed_relay_urls"
        );
    }
}

/// Parses and validates a list of relay URLs against the HTTPS / loopback-only policy.
pub fn parse_and_validate_relays(
    raw_urls: &[String],
    allow_insecure_http: bool,
) -> anyhow::Result<Vec<Url>> {
    let mut out = Vec::with_capacity(raw_urls.len());
    for raw in raw_urls {
        let u = Url::parse(raw).with_context(|| format!("invalid relay URL {raw:?}"))?;
        validate_control_plane_url("relay", &u, allow_insecure_http)?;
        out.push(u);
    }
    Ok(out)
}

/// Loads the device's 32-byte transport master seed from `keychain` without creating one.
pub fn load_master_seed_opt(keychain: &dyn HotKeychainStore) -> anyhow::Result<Option<[u8; 32]>> {
    let slot = HotKeySlot::DeviceTransportMasterSeed;
    let Some(existing) = keychain.load_hot_secret(&slot)? else {
        return Ok(None);
    };
    let arr: [u8; 32] = existing
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt device transport master seed length"))?;
    Ok(Some(arr))
}

/// Loads the device's 32-byte transport master seed from `keychain`, failing closed if absent
/// (never generates or persists a new seed).
pub fn load_master_seed_readonly(keychain: &dyn HotKeychainStore) -> anyhow::Result<[u8; 32]> {
    load_master_seed_opt(keychain)?
        .ok_or_else(|| anyhow::anyhow!("device transport master seed not found in local keychain"))
}

/// Loads the device's 32-byte transport master seed from `keychain`, generating and persisting
/// one if absent.
pub fn load_or_init_master_seed(keychain: &dyn HotKeychainStore) -> anyhow::Result<[u8; 32]> {
    if let Some(seed) = load_master_seed_opt(keychain)? {
        return Ok(seed);
    }
    let slot = HotKeySlot::DeviceTransportMasterSeed;
    let mut seed = [0u8; 32];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut seed)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating master seed"))?;
    keychain.store_hot_secret(&slot, KeySyncPolicy::ThisDeviceOnlyNonSynchronizable, &seed)?;
    Ok(seed)
}

/// Counts `SelfRevokeDevice` entries appended after the most recent `GMK`-rotating
/// Layer-0 operation (`Genesis`, `RevokeDevice`, `Relink`, `RotateOwner`,
/// `RotateRecoveryKey`). Automatically returns `0` once any `GMK` rotation lands.
pub fn count_self_revokes_since_last_gmk_rotation(state: &hogman_dag::AuthorityState) -> usize {
    let mut count = 0usize;
    for seq in (1..=state.head_seq()).rev() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        if entry.body.op.is_gmk_rotate_op() {
            break;
        }
        if matches!(entry.body.op, hogman_dag::LogOp::SelfRevokeDevice(_)) {
            count += 1;
        }
    }
    count
}
