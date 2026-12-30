//! Offline recovery-key attestation and forward-only owner/recovery rotation cutover helpers
//! (`M1`, `R3-ops-2`, `D-106`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, CanonicalCbor, DeviceRecord, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, FRESHNESS_MAX_TTL_SECS, FreshnessAttestation, Gmk, GroupId, HybridKemKeyPair,
    HybridKemPublicKey, LogOp, PROTOCOL_VERSION, PenSlugBinding, RecoveryPhrase, RotateOwnerOp,
    SigAlg, SignedDirectorySnapshot, SignedLogEntry, UnsignedLogEntry, compute_key_commit,
    compute_owner_ek_hash, decrypt_recovery_dk, encrypt_directory, sign_acme_owner_rotate,
    sign_epoch_freshness_attestation, sign_freshness_attestation, sign_pen_slug_binding,
    unwrap_gmk, validate_directory_display_str, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord, PenLifecycleStatus,
    load_authority_state_from_file_with_pin, load_authority_state_from_user_file_with_pin,
};

use super::directory::publish_directory_with_state;
use super::sync_reconstruct::{
    PHASE_B_IDENTITY_UPGRADE_MSG, decrypt_latest_directory, fetch_entry_checkpoint_pairs,
    map_canonical_cbor_upgrade_error, reconstruct_verified_state_for_record,
};
use super::{
    delete_pending_owner_kem_keypair, delete_pending_owner_secret_key, resolve_pen,
    store_owner_kem_keypair, store_pen_gmk, store_pending_owner_kem_keypair,
    store_pending_owner_secret_key, unix_now_secs,
};

/// Human-readable device summary reported in `hogman recover` audit output (`D-106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryDeviceSummary {
    pub device_pubkey: Ed25519PublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub is_local_device: bool,
}

/// Device revocation policy for forward-only `RotateOwner` (`hogman recover`, `D-106`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryRevocationPolicy {
    /// Safe default: revoke EVERY active Layer-0 device except this local device (when active)
    /// and any explicitly listed `keep_devices`, plus any explicitly listed `extra_revokes`
    /// (which may also revoke the local device itself).
    RevokeAllOthers {
        keep_devices: BTreeSet<Ed25519PublicKey>,
        extra_revokes: BTreeSet<Ed25519PublicKey>,
    },
    /// Surgical revocation (`--keep-all-others`): keep every currently active device except
    /// those explicitly listed in `revoked_devices`.
    KeepAllOthers {
        revoked_devices: BTreeSet<Ed25519PublicKey>,
    },
}

impl Default for RecoveryRevocationPolicy {
    fn default() -> Self {
        Self::RevokeAllOthers {
            keep_devices: BTreeSet::new(),
            extra_revokes: BTreeSet::new(),
        }
    }
}

/// Result of planning forward-only `RotateOwner` ownership recovery (`plan_recover_rotate_owner`)
/// BEFORE any keygen, signing, registry mutation, or local store/keychain write (`D-106`).
#[derive(Debug, Clone)]
pub struct RecoverRotateOwnerPlan {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub previous_owner_epoch: u64,
    pub new_owner_epoch: u64,
    pub next_seq: u64,
    pub next_gmk_epoch: u64,
    pub cancels_pending_delete: bool,
    pub unfreezes_equivocation: bool,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_device_summaries: Vec<RecoveryDeviceSummary>,
    pub kept_devices: Vec<Ed25519PublicKey>,
    pub kept_device_summaries: Vec<RecoveryDeviceSummary>,
    pub already_revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_grants_count: usize,
    pub stripped_directory_members: usize,
    pub stripped_directory_shares: usize,
    pub stripped_share_names: Vec<String>,
    pub stripped_relay_overrides: bool,
    pub stripped_relay_urls: Vec<String>,
    pub local_device_already_revoked: bool,
    pub local_device_survives: bool,
    pub retired_handles_count: usize,
    pub handles_exhausted_at_unix: Option<i64>,
    pub clear_retired_handles: bool,
    state: AuthorityState,
    rec: PenClientRecord,
    prev_dir: Option<DirectorySnapshot>,
    revoked_set: BTreeSet<Ed25519PublicKey>,
    surviving_devices: BTreeMap<Ed25519PublicKey, DeviceRecord>,
    offline: bool,
    allow_insecure_http: bool,
}

/// Result of executing forward-only `RotateOwner` ownership recovery (`hogman recover`), always
/// rotating both `sk_owner` and `owner_kem` (`owner_dk` / `owner_ek`) with a fresh Layer-0
/// `owner_ek_hash`, rebuilding a clean `DirectorySnapshot`, and revoking all active `CertGrant`s.
#[derive(Debug, Clone, Serialize)]
pub struct RecoverRotateOwnerOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub previous_owner_epoch: u64,
    pub new_owner_epoch: u64,
    pub pk_owner_new: Ed25519PublicKey,
    pub owner_ek_hash_hex: String,
    pub entry_seq: u64,
    pub gmk_epoch: u64,
    pub directory_seq: u64,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_device_summaries: Vec<RecoveryDeviceSummary>,
    pub kept_devices: Vec<Ed25519PublicKey>,
    pub kept_device_summaries: Vec<RecoveryDeviceSummary>,
    pub already_revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_grants_count: usize,
    pub stripped_directory_members: usize,
    pub stripped_directory_shares: usize,
    pub stripped_share_names: Vec<String>,
    pub stripped_relay_overrides: bool,
    pub stripped_relay_urls: Vec<String>,
    pub local_device_already_revoked: bool,
    pub local_device_survives: bool,
    pub retired_handles_cleared: usize,
    pub cleared_handles_exhausted: bool,
    pub registry_synced: bool,
    pub owner_key_custody: String,
}

fn build_device_summary(
    pk: Ed25519PublicKey,
    local_device_pubkey: Ed25519PublicKey,
    prev_dir: Option<&DirectorySnapshot>,
) -> RecoveryDeviceSummary {
    let profile = prev_dir.and_then(|d| d.members.get(&pk));
    RecoveryDeviceSummary {
        device_pubkey: pk,
        handle: profile.map(|p| p.handle.clone()),
        device_name: profile.map(|p| p.device_name.clone()),
        is_local_device: pk == local_device_pubkey,
    }
}

fn resolve_recovery_devices(
    state: &AuthorityState,
    local_device_pubkey: Ed25519PublicKey,
    policy: &RecoveryRevocationPolicy,
) -> anyhow::Result<(
    BTreeSet<Ed25519PublicKey>,
    Vec<Ed25519PublicKey>,
    Vec<Ed25519PublicKey>,
)> {
    let already_revoked: Vec<Ed25519PublicKey> = state.revoked_pubkeys().iter().copied().collect();
    match policy {
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices,
            extra_revokes,
        } => {
            for pk in keep_devices {
                if extra_revokes.contains(pk) {
                    bail!(
                        "device {} cannot be specified in both --keep-device and --revoke",
                        pk.to_hex()
                    );
                }
                if state.revoked_pubkeys().contains(pk) {
                    bail!(
                        "cannot --keep-device {}: device is already permanently revoked and must re-enroll with a fresh keypair via `hogman open` -> `hogman knock` -> `hogman approve`",
                        pk.to_hex()
                    );
                }
                if !state.active_devices().contains_key(pk) {
                    bail!(
                        "cannot --keep-device {}: device is not an active device in this pen",
                        pk.to_hex()
                    );
                }
            }
            let mut surviving = keep_devices.clone();
            if state.active_devices().contains_key(&local_device_pubkey)
                && !extra_revokes.contains(&local_device_pubkey)
            {
                surviving.insert(local_device_pubkey);
            }
            let mut revoked = extra_revokes.clone();
            for &pk in state.active_devices().keys() {
                if !surviving.contains(&pk) {
                    revoked.insert(pk);
                }
            }
            Ok((revoked, surviving.into_iter().collect(), already_revoked))
        }
        RecoveryRevocationPolicy::KeepAllOthers { revoked_devices } => {
            let revoked = revoked_devices.clone();
            let kept = state
                .active_devices()
                .keys()
                .copied()
                .filter(|pk| !revoked.contains(pk))
                .collect();
            Ok((revoked, kept, already_revoked))
        }
    }
}

struct DirectoryCleanupSummary {
    stripped_members: usize,
    stripped_share_names: Vec<String>,
    stripped_relay_urls: Vec<String>,
}

fn summarize_directory_cleanup(
    prev_dir: Option<&DirectorySnapshot>,
    rec: &PenClientRecord,
    surviving_devices: &BTreeMap<Ed25519PublicKey, DeviceRecord>,
) -> DirectoryCleanupSummary {
    let mut stripped_members = 0usize;
    if let Some(prev) = prev_dir {
        for (pk, profile) in &prev.members {
            let keep = surviving_devices.contains_key(pk)
                && validate_directory_display_str("member.handle", &profile.handle).is_ok()
                && validate_directory_display_str("member.device_name", &profile.device_name)
                    .is_ok();
            if !keep {
                stripped_members += 1;
            }
        }
    }

    let stripped_share_names: Vec<String> = prev_dir
        .map(|d| d.shares.keys().cloned().collect())
        .unwrap_or_default();

    let mut relay_set = BTreeSet::new();
    let normalize_relay = |raw: &str| -> String {
        url::Url::parse(raw)
            .map(|u| u.as_str().trim_end_matches('/').to_owned())
            .unwrap_or_else(|_| raw.trim_end_matches('/').to_owned())
    };
    if let Some(prev) = prev_dir {
        for url in &prev.allowed_relay_urls {
            relay_set.insert(normalize_relay(url));
        }
    }
    for url in &rec.owner_signed_relay_urls {
        relay_set.insert(normalize_relay(url.as_str()));
    }
    let stripped_relay_urls: Vec<String> = relay_set.into_iter().collect();

    DirectoryCleanupSummary {
        stripped_members,
        stripped_share_names,
        stripped_relay_urls,
    }
}

struct CleanDirectoryBuild {
    snapshot: DirectorySnapshot,
    stripped_members: usize,
    stripped_share_names: Vec<String>,
    stripped_relay_urls: Vec<String>,
}

/// Hydrates the best verified pre-recovery [`DirectorySnapshot`] using the offline recovery
/// phrase (to unwrap the active `GMK` from `state` when local `rec.directory` is absent or
/// behind `(state.owner_epoch(), state.gmk_epoch())`), preferring newer verified remote
/// `SignedDirectorySnapshot` payloads when available and propagating `DagError::CanonicalCbor`
/// upgrade errors fail-closed.
async fn hydrate_pre_recovery_directory(
    rec: &PenClientRecord,
    state: &AuthorityState,
    phrase: &RecoveryPhrase,
    client_opt: Option<&RegistryClient>,
) -> anyhow::Result<Option<DirectorySnapshot>> {
    let derived = phrase.derive_secrets();
    let same_epoch = (state.owner_epoch(), state.gmk_epoch()) == (rec.owner_epoch, rec.gmk_epoch);

    let recovered_gmk = (|| -> Option<Gmk> {
        let dk_recovery = decrypt_recovery_dk(
            derived.kek_recovery(),
            &state.group_id(),
            state.recovery_epoch(),
            &state.pk_recovery(),
            state.ek_recovery(),
            state.enc_dk_recovery(),
        )
        .ok()?;
        for seq in (1..=state.head_seq()).rev() {
            let Some(entry) = state.entry(seq) else {
                continue;
            };
            let Some((gmk_epoch, key_commit, recovery_wrap)) = entry.body.op.recovery_wrap_info()
            else {
                continue;
            };
            if entry.body.owner_epoch != state.owner_epoch() || gmk_epoch != state.gmk_epoch() {
                continue;
            }
            if let Ok(gmk) = unwrap_gmk(
                recovery_wrap,
                &dk_recovery,
                &state.group_id(),
                entry.body.owner_epoch,
                gmk_epoch,
                &state.pk_recovery(),
                key_commit,
            ) {
                return Some(gmk);
            }
        }
        None
    })();

    if let Some(ref gmk) = recovered_gmk {
        if let Some(client) = client_opt
            && let Ok(Some(cbor)) = client
                .get_directory(&rec.group_id, derived.sk_recovery())
                .await
        {
            let signed = SignedDirectorySnapshot::from_canonical_cbor(&cbor)
                .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
            let snap = signed
                .verify_and_decrypt(
                    &rec.group_id,
                    &state.pk_owner(),
                    state.owner_epoch(),
                    state.gmk_epoch(),
                    gmk,
                )
                .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
            if rec.directory.is_none() || !same_epoch || signed.body.dir_seq > rec.directory_seq {
                return Ok(Some(snap));
            }
        }

        if (rec.directory.is_none() || !same_epoch)
            && let Some(inline_dir) = decrypt_latest_directory(state, gmk)?
        {
            return Ok(Some(inline_dir));
        }
    }

    Ok(rec.directory.clone())
}

/// Rebuilds a clean [`DirectorySnapshot`] from scratch for `RotateOwner` without trusting
/// thief-edited directory entries:
/// - `pen_slug` is always taken from the pinned local `PenClientRecord`
/// - `members` is strictly filtered to `surviving_devices` only (display-validated)
/// - `shares` is cleared completely so zero thief-added shares or revoked `CertGrant`s survive
/// - `allowed_relay_urls` is cleared so zero thief-injected relay overrides survive
/// - `pen_slug_binding` and `owner_ek` are freshly populated for the new `owner_epoch`
/// - On a Phase-B pen (`prev_dir.uses_phase_b_identity()`), preserves `retired_handles`,
///   `handles_exhausted_at_unix`, and every surviving member's `member_id`, and retires
///   `(handle -> member_id)` for every member stripped with zero surviving devices (setting
///   `handles_exhausted_at_unix` on 512-cap overflow without ever failing on cap overflow).
///   Fails closed with [`PHASE_B_IDENTITY_UPGRADE_MSG`] if the resulting Phase-B snapshot
///   cannot satisfy Phase-B identity invariants (e.g. zero surviving Phase-B members while
///   `retired_handles` or `handles_exhausted_at_unix` is present).
fn build_clean_recovery_directory(
    prev_dir: Option<&DirectorySnapshot>,
    rec: &PenClientRecord,
    surviving_devices: &BTreeMap<Ed25519PublicKey, DeviceRecord>,
    pen_slug_binding: PenSlugBinding,
    owner_ek_new: HybridKemPublicKey,
    clear_retired_handles: bool,
    now_unix: i64,
) -> anyhow::Result<CleanDirectoryBuild> {
    let pen_name = prev_dir
        .map(|d| d.pen_name.as_str())
        .filter(|n| !n.is_empty() && validate_directory_display_str("pen_name", n).is_ok())
        .unwrap_or(&rec.pen_slug)
        .to_owned();

    let cleanup = summarize_directory_cleanup(prev_dir, rec, surviving_devices);

    let snapshot = if let Some(prev) = prev_dir.filter(|d| d.uses_phase_b_identity()) {
        let mut snap = DirectorySnapshot {
            pen_name,
            pen_slug: rec.pen_slug.clone(),
            members: prev.members.clone(),
            shares: BTreeMap::new(),
            pen_slug_binding: Some(pen_slug_binding),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(owner_ek_new),
            retired_handles: prev.retired_handles.clone(),
            handles_exhausted_at_unix: prev.handles_exhausted_at_unix,
            members_can_host: prev.members_can_host,
        };
        let stripped_pks: Vec<Ed25519PublicKey> = prev
            .members
            .iter()
            .filter_map(|(pk, profile)| {
                let keep = surviving_devices.contains_key(pk)
                    && validate_directory_display_str("member.handle", &profile.handle).is_ok()
                    && validate_directory_display_str("member.device_name", &profile.device_name)
                        .is_ok();
                (!keep).then_some(*pk)
            })
            .collect();
        snap.remove_devices_and_retire_phase_b_handles(&stripped_pks, now_unix);
        if clear_retired_handles {
            snap.retired_handles.clear();
            snap.handles_exhausted_at_unix = None;
        }
        if snap.validate_display_fields().is_err() {
            bail!("{PHASE_B_IDENTITY_UPGRADE_MSG}");
        }
        snap
    } else {
        let mut members = BTreeMap::new();
        if let Some(prev) = prev_dir {
            for (pk, profile) in &prev.members {
                if surviving_devices.contains_key(pk)
                    && validate_directory_display_str("member.handle", &profile.handle).is_ok()
                    && validate_directory_display_str("member.device_name", &profile.device_name)
                        .is_ok()
                {
                    members.insert(*pk, profile.clone());
                }
            }
        }
        DirectorySnapshot {
            pen_name,
            pen_slug: rec.pen_slug.clone(),
            members,
            shares: BTreeMap::new(),
            pen_slug_binding: Some(pen_slug_binding),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(owner_ek_new),
            retired_handles: BTreeMap::new(),
            handles_exhausted_at_unix: None,
            members_can_host: prev_dir.is_none_or(|d| d.members_can_host),
        }
    };

    Ok(CleanDirectoryBuild {
        snapshot,
        stripped_members: cleanup.stripped_members,
        stripped_share_names: cleanup.stripped_share_names,
        stripped_relay_urls: cleanup.stripped_relay_urls,
    })
}

/// Plans a forward-only `RotateOwner` recovery transition for `pen_slug` strictly read-only:
/// performs ZERO keygen, ZERO entry signing, ZERO registry writes, and ZERO local store or
/// keychain mutations (`D-106`).
#[allow(clippy::too_many_arguments)]
pub async fn plan_recover_rotate_owner(
    store: &ClientStore,
    pen_slug: &str,
    phrase: &RecoveryPhrase,
    policy: RecoveryRevocationPolicy,
    authority_log_override: Option<&Path>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerPlan> {
    plan_recover_rotate_owner_with_options(
        store,
        pen_slug,
        phrase,
        policy,
        authority_log_override,
        offline,
        allow_insecure_http,
        false,
    )
    .await
}

/// Same as [`plan_recover_rotate_owner`], optionally enabling `clear_retired_handles`
/// (`hogman recover --clear-retired-handles`, resetting `retired_handles` and
/// `handles_exhausted_at_unix` after explicit owner confirmation).
#[allow(clippy::too_many_arguments)]
pub async fn plan_recover_rotate_owner_with_options(
    store: &ClientStore,
    pen_slug: &str,
    phrase: &RecoveryPhrase,
    policy: RecoveryRevocationPolicy,
    authority_log_override: Option<&Path>,
    offline: bool,
    allow_insecure_http: bool,
    clear_retired_handles: bool,
) -> anyhow::Result<RecoverRotateOwnerPlan> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let derived = phrase.derive_secrets();
    if derived.pk_recovery() != rec.pk_recovery {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'; check word order and spelling (each pen has its own recovery phrase)",
            rec.pen_slug
        );
    }

    let (state, client_opt) = if let Some(path) = authority_log_override {
        let st = load_authority_state_from_user_file_with_pin(
            path,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            rec.min_owner_epoch,
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
        rec.verify_authority_state(&st)?;
        (st, None)
    } else if !offline {
        let client = RegistryClient::for_state_dir(
            store.root_dir(),
            rec.registry_url.clone(),
            allow_insecure_http,
        )?;
        let (stored_entries, _meta) = client
            .fetch_entries_paginated(derived.sk_recovery(), &rec.group_id, 0)
            .await?;
        let pairs = fetch_entry_checkpoint_pairs(
            &client,
            derived.sk_recovery(),
            &rec.group_id,
            stored_entries,
        )
        .await?;
        let st = reconstruct_verified_state_for_record(&rec, pairs)?;
        (st, Some(client))
    } else {
        let log_path = store.authority_log_path(&rec.group_id);
        if !log_path.exists() {
            bail!(
                "no local authority log found for pen '{}' in --offline mode",
                rec.pen_slug
            );
        }
        let st = load_authority_state_from_file_with_pin(
            &log_path,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            rec.min_owner_epoch.max(1),
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
        rec.verify_authority_state(&st)?;
        (st, None)
    };

    if derived.pk_recovery() != state.pk_recovery() {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'; check word order and spelling (each pen has its own recovery phrase)",
            rec.pen_slug
        );
    }

    let prev_dir = hydrate_pre_recovery_directory(&rec, &state, phrase, client_opt.as_ref()).await?;

    let (revoked_set, kept_devices, already_revoked_devices) =
        resolve_recovery_devices(&state, rec.device_pubkey, &policy)?;
    let revoked_grants_count = state.active_grants().len();

    let surviving_devices: BTreeMap<Ed25519PublicKey, DeviceRecord> = state
        .active_devices()
        .iter()
        .filter(|(pk, _)| !revoked_set.contains(*pk))
        .map(|(pk, dev)| (*pk, dev.clone()))
        .collect();

    // Fail closed during planning if this pen uses Phase-B identity metadata and recovery
    // would produce a snapshot violating Phase-B identity invariants (e.g. zero surviving
    // Phase-B members while retired_handles / handles_exhausted_at_unix must be preserved).
    if let Some(ref prev) = prev_dir
        && prev.uses_phase_b_identity()
    {
        let mut preview = DirectorySnapshot {
            pen_name: prev.pen_name.clone(),
            pen_slug: rec.pen_slug.clone(),
            members: prev.members.clone(),
            shares: BTreeMap::new(),
            pen_slug_binding: None,
            allowed_relay_urls: Vec::new(),
            owner_ek: None,
            retired_handles: prev.retired_handles.clone(),
            handles_exhausted_at_unix: prev.handles_exhausted_at_unix,
            members_can_host: prev.members_can_host,
        };
        let stripped_pks: Vec<Ed25519PublicKey> = prev
            .members
            .iter()
            .filter_map(|(pk, profile)| {
                let keep = surviving_devices.contains_key(pk)
                    && validate_directory_display_str("member.handle", &profile.handle).is_ok()
                    && validate_directory_display_str("member.device_name", &profile.device_name)
                        .is_ok();
                (!keep).then_some(*pk)
            })
            .collect();
        preview.remove_devices_and_retire_phase_b_handles(&stripped_pks, unix_now_secs());
        if clear_retired_handles {
            preview.retired_handles.clear();
            preview.handles_exhausted_at_unix = None;
        }
        if preview.validate_identity_invariants().is_err() {
            bail!("{PHASE_B_IDENTITY_UPGRADE_MSG}");
        }
    }

    let retired_handles_count = prev_dir.as_ref().map_or(0, |d| d.retired_handles.len());
    let handles_exhausted_at_unix = prev_dir.as_ref().and_then(|d| d.handles_exhausted_at_unix);

    let revoked_devices: Vec<Ed25519PublicKey> = revoked_set.iter().copied().collect();
    let revoked_device_summaries: Vec<RecoveryDeviceSummary> = revoked_devices
        .iter()
        .copied()
        .map(|pk| build_device_summary(pk, rec.device_pubkey, prev_dir.as_ref()))
        .collect();
    let kept_device_summaries: Vec<RecoveryDeviceSummary> = kept_devices
        .iter()
        .copied()
        .map(|pk| build_device_summary(pk, rec.device_pubkey, prev_dir.as_ref()))
        .collect();

    let cleanup = summarize_directory_cleanup(prev_dir.as_ref(), &rec, &surviving_devices);
    let local_device_already_revoked = state.revoked_pubkeys().contains(&rec.device_pubkey);
    let local_device_survives = surviving_devices.contains_key(&rec.device_pubkey);

    let previous_owner_epoch = state.owner_epoch();
    let new_owner_epoch = previous_owner_epoch
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("owner_epoch overflow"))?;
    let next_gmk_epoch = state
        .gmk_epoch()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("gmk_epoch overflow"))?;
    let next_seq = state
        .head_seq()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("head_seq overflow"))?;

    Ok(RecoverRotateOwnerPlan {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug.clone(),
        previous_owner_epoch,
        new_owner_epoch,
        next_seq,
        next_gmk_epoch,
        cancels_pending_delete: state.is_pending_delete(),
        unfreezes_equivocation: state.is_frozen(),
        revoked_devices,
        revoked_device_summaries,
        kept_devices,
        kept_device_summaries,
        already_revoked_devices,
        revoked_grants_count,
        stripped_directory_members: cleanup.stripped_members,
        stripped_directory_shares: cleanup.stripped_share_names.len(),
        stripped_share_names: cleanup.stripped_share_names,
        stripped_relay_overrides: !cleanup.stripped_relay_urls.is_empty(),
        stripped_relay_urls: cleanup.stripped_relay_urls,
        local_device_already_revoked,
        local_device_survives,
        retired_handles_count,
        handles_exhausted_at_unix,
        clear_retired_handles,
        state,
        rec,
        prev_dir,
        revoked_set,
        surviving_devices,
        offline,
        allow_insecure_http,
    })
}

/// Executes a previously previewed [`RecoverRotateOwnerPlan`]: generates fresh `sk_owner_new` and
/// `owner_kem_new`, signs & submits forward-only `RotateOwner`, rotates local keychain slots,
/// updates `PenClientRecord` (preserving `Quarantined` status if the local device does not survive),
/// and publishes a clean rebuilt `DirectorySnapshot`.
pub async fn execute_recover_rotate_owner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    execute_recover_rotate_owner_with_vault_password(store, keychain, phrase, plan, None).await
}

/// Same as [`execute_recover_rotate_owner`], optionally sealing the staged and promoted
/// replacement owner keys into `HGO1` bundles with `seal_password` (never decrypting or
/// touching any old forgotten active vault) or explicitly clearing any stale sealed vault
/// when `seal_password` is `None`.
pub async fn execute_recover_rotate_owner_with_vault_password(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    seal_password: Option<&str>,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let RecoverRotateOwnerPlan {
        group_id: _,
        pen_slug: _,
        previous_owner_epoch: prev_owner_epoch,
        new_owner_epoch,
        next_seq: new_seq,
        next_gmk_epoch,
        cancels_pending_delete: _,
        unfreezes_equivocation: _,
        revoked_devices,
        revoked_device_summaries,
        kept_devices,
        kept_device_summaries,
        already_revoked_devices,
        revoked_grants_count,
        stripped_directory_members: _,
        stripped_directory_shares: _,
        stripped_share_names: _,
        stripped_relay_overrides: _,
        stripped_relay_urls: _,
        local_device_already_revoked,
        local_device_survives,
        retired_handles_count,
        handles_exhausted_at_unix,
        clear_retired_handles,
        mut state,
        rec,
        prev_dir,
        revoked_set,
        surviving_devices,
        offline,
        allow_insecure_http,
    } = plan;

    let derived = phrase.derive_secrets();
    if derived.pk_recovery() != state.pk_recovery() {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'; check word order and spelling (each pen has its own recovery phrase)",
            rec.pen_slug
        );
    }

    let client_opt = if !offline {
        Some(RegistryClient::for_state_dir(
            store.root_dir(),
            rec.registry_url.clone(),
            allow_insecure_http,
        )?)
    } else {
        None
    };

    let prev_seq = state.head_seq();
    let prev_hash = state.head_hash();

    // ALWAYS generate fresh `sk_owner_new` AND fresh `owner_kem_new` (`#4680` §2).
    let sk_owner_new = Ed25519SecretKey::generate()?;
    let pk_owner_new = sk_owner_new.public_key();
    let owner_kem_new = HybridKemKeyPair::generate()?;
    let owner_ek_new = owner_kem_new.public_key()?;
    let owner_ek_hash_new = compute_owner_ek_hash(&owner_ek_new)?;

    let new_gmk = Gmk::generate()?;
    let key_commit = compute_key_commit(&rec.group_id, new_owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &rec.group_id,
        new_owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let now_unix = unix_now_secs();
    let pen_slug_binding =
        sign_pen_slug_binding(&sk_owner_new, rec.group_id, new_owner_epoch, &rec.pen_slug)?;
    let clean_dir = build_clean_recovery_directory(
        prev_dir.as_ref(),
        &rec,
        &surviving_devices,
        pen_slug_binding.clone(),
        owner_ek_new,
        clear_retired_handles,
        now_unix,
    )?;
    let dir_snap = clean_dir.snapshot;

    let enc_dir = encrypt_directory(
        &new_gmk,
        &rec.group_id,
        new_owner_epoch,
        next_gmk_epoch,
        new_seq,
        &derived.pk_recovery(),
        &dir_snap,
    )?;

    let ns1_rotate_sig = sign_acme_owner_rotate(
        derived.sk_recovery(),
        &rec.group_id,
        new_owner_epoch,
        &pk_owner_new,
    );
    let freshness_attestation = sign_epoch_freshness_attestation(
        derived.sk_recovery(),
        rec.group_id,
        new_owner_epoch,
        state.recovery_epoch(),
        prev_seq,
        prev_hash.0,
        now_unix,
    )?;

    let rotate_entry: SignedLogEntry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: new_seq,
        prev_hash,
        owner_epoch: new_owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: derived.pk_recovery(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(state.ek_recovery().wrap_alg),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch,
            pk_owner_new,
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: revoked_set,
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
            ns1_rotate_sig,
            freshness_attestation,
            owner_ek_hash: Some(owner_ek_hash_new),
        })),
    }
    .sign(derived.sk_recovery())?;

    state.apply_entry(rotate_entry.clone(), None)?;
    state.verify_pen_slug_binding(&pen_slug_binding)?;
    let post_freshness =
        mint_freshness_attestation_for_state(derived.sk_recovery(), &state, now_unix)?;

    let mut wraps = Vec::with_capacity(state.active_devices().len());
    for (dev_pk, dev_rec) in state.active_devices() {
        let wrapped = wrap_gmk(
            &new_gmk,
            &dev_rec.ek,
            &rec.group_id,
            new_owner_epoch,
            next_gmk_epoch,
            dev_pk,
        )?;
        wraps.push(WrapUpload::from_wrapped_gmk(
            new_owner_epoch,
            next_gmk_epoch,
            dev_pk,
            &wrapped,
        )?);
    }

    // Pre-seal replacement pending & active HGO1 bundles OUTSIDE `.state.lock` when sealing so
    // Argon2id never holds the state lock and old forgotten vaults are never touched (`I-137`).
    let pre_sealed_bundles = match seal_password {
        Some(pw) => {
            crate::state::validate_new_owner_password(pw)?;
            let pending_sealed = crate::state::seal_pending_hgo1_bundle(
                rec.group_id,
                new_owner_epoch,
                Some(&sk_owner_new),
                Some(&owner_kem_new),
                pw,
            )?;
            let active_sealed = crate::state::seal_active_hgo1_bundle(
                rec.group_id,
                &sk_owner_new,
                Some(&owner_kem_new),
                pw,
            )?;
            Some((pending_sealed, active_sealed))
        }
        None => None,
    };

    // Stage replacement owner keys in pending slots (or pending-owner-vault) and persist pending
    // RotateOwner under ONE exclusive `.state.lock` BEFORE network I/O; promote to active ONLY
    // once accepted by registry (or immediately in --offline mode) so a transient network failure
    // never clobbers the active epoch's owner key material and a concurrent `hogman leave` cannot
    // race with staged files.
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        None,
        |_| Ok(()),
        |_rec, root_dir| {
            if let Some((ref pending_sealed, _)) = pre_sealed_bundles {
                keychain.write_sealed_pending_owner_vault(rec.group_id, pending_sealed)?;
                delete_pending_owner_secret_key(keychain, rec.group_id)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                delete_pending_owner_kem_keypair(keychain, rec.group_id)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
            } else {
                keychain.delete_sealed_pending_owner_vault(rec.group_id)?;
                store_pending_owner_secret_key(
                    keychain,
                    rec.group_id,
                    new_owner_epoch,
                    &sk_owner_new,
                )
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
                store_pending_owner_kem_keypair(
                    keychain,
                    rec.group_id,
                    new_owner_epoch,
                    &owner_kem_new,
                )
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
            }
            ClientStore::write_pending_op_locked(root_dir, &rotate_entry)?;
            Ok(())
        },
    )?;

    let mut registry_synced = false;
    if let Some(ref client) = client_opt {
        client
            .append_entry(
                derived.sk_recovery(),
                &rec.group_id,
                &rotate_entry,
                None,
                &wraps,
            )
            .await?;
        store.clear_pending_op(&rec.group_id, rotate_entry.body.seq)?;
        registry_synced = true;
    }

    let dir_for_store = dir_snap.clone();
    let sealed_post_recovery = pre_sealed_bundles.is_some();
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.min_owner_epoch = updated_rec.min_owner_epoch.max(state.owner_epoch());
            updated_rec.recovery_epoch = state.recovery_epoch();
            updated_rec.gmk_epoch = state.gmk_epoch();
            updated_rec.pk_owner = state.pk_owner();
            updated_rec.pk_recovery = state.pk_recovery();
            updated_rec.pen_slug_binding = Some(pen_slug_binding);
            updated_rec.freshness_attestation = Some(post_freshness);
            updated_rec.owner_vault_sealed = sealed_post_recovery;
            if state
                .active_devices()
                .contains_key(&updated_rec.device_pubkey)
            {
                updated_rec.status = PenLifecycleStatus::Active;
                updated_rec.is_host = state.is_host_active(&updated_rec.device_pubkey);
            } else {
                let existing_revoked_seq = match &updated_rec.status {
                    PenLifecycleStatus::Quarantined { revoked_at_seq, .. } => *revoked_at_seq,
                    _ => None,
                };
                let reason = if local_device_already_revoked {
                    "local device was permanently revoked prior to ownership recovery; re-enroll a fresh device under the new owner key".to_owned()
                } else {
                    "local device was revoked during ownership recovery; re-enroll a fresh device under the new owner key".to_owned()
                };
                updated_rec.status = PenLifecycleStatus::Quarantined {
                    reason,
                    revoked_at_seq: Some(existing_revoked_seq.unwrap_or_else(|| state.head_seq())),
                    webview_cache_purged: true,
                };
                updated_rec.is_host = false;
            }
            updated_rec.directory_seq = 0;
            updated_rec.directory = Some(dir_for_store);
            // Strip any potentially thief-edited relay allowlist overrides before publishing
            // the clean recovery directory snapshot.
            updated_rec.owner_signed_relay_urls.clear();
            updated_rec.pending_restored_member_ids.clear();
            updated_rec.reset_host_shares_for_new_epoch();
            updated_rec.reconcile_share_pins_with_state(&state);
            updated_rec.prune_auto_renew_against_state(&state);
            Ok(())
        },
        |updated_rec, root_dir| {
            if let Some((_, ref active_sealed)) = pre_sealed_bundles {
                keychain.write_sealed_active_owner_vault(rec.group_id, active_sealed)?;
                keychain.delete_sealed_pending_owner_vault(rec.group_id)?;
                let _ = keychain.wipe_legacy_plaintext_owner_files(rec.group_id)?;
            } else {
                // Explicitly wipe any stale sealed active/pending vaults BEFORE writing new
                // plaintext owner slots so an old vault never shadows the rotated key (`I-137`).
                keychain.delete_sealed_active_owner_vault(rec.group_id)?;
                keychain.delete_sealed_pending_owner_vault(rec.group_id)?;
                keychain.store_secret(
                    &KeychainSlot::owner_key(rec.group_id),
                    KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                    sk_owner_new.as_bytes(),
                )?;
                store_owner_kem_keypair(keychain, rec.group_id, &owner_kem_new)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                delete_pending_owner_secret_key(keychain, rec.group_id)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                delete_pending_owner_kem_keypair(keychain, rec.group_id)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
            }
            let gmk_res = store_pen_gmk(keychain, rec.group_id, &new_gmk)
                .map_err(|e| crate::CliError::Config(e.to_string()));
            let wakes_res =
                if matches!(updated_rec.status, PenLifecycleStatus::Quarantined { .. }) {
                    crate::state::wipe_pen_wakes_file_locked(root_dir, &rec.group_id)
                } else {
                    crate::state::purge_revoked_bot_wakes_locked(root_dir, &rec.group_id, &state)
                        .map(|_| ())
                };
            gmk_res?;
            wakes_res?;
            Ok(())
        },
    )?;

    let owner_key_custody = if sealed_post_recovery {
        crate::state::OwnerCustodyKind::PasswordSealed
            .as_str()
            .to_owned()
    } else {
        crate::state::OwnerCustodyKind::PlaintextFile
            .as_str()
            .to_owned()
    };

    let pub_out = publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner_new,
        dir_snap,
        0,
    )
    .await?;

    let stripped_relay_overrides = !clean_dir.stripped_relay_urls.is_empty();
    let stripped_directory_shares = clean_dir.stripped_share_names.len();

    Ok(RecoverRotateOwnerOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        previous_owner_epoch: prev_owner_epoch,
        new_owner_epoch,
        pk_owner_new,
        owner_ek_hash_hex: hex::encode(owner_ek_hash_new),
        entry_seq: rotate_entry.body.seq,
        gmk_epoch: next_gmk_epoch,
        directory_seq: pub_out.dir_seq,
        revoked_devices,
        revoked_device_summaries,
        kept_devices,
        kept_device_summaries,
        already_revoked_devices,
        revoked_grants_count,
        stripped_directory_members: clean_dir.stripped_members,
        stripped_directory_shares,
        stripped_share_names: clean_dir.stripped_share_names,
        stripped_relay_overrides,
        stripped_relay_urls: clean_dir.stripped_relay_urls,
        local_device_already_revoked,
        local_device_survives,
        retired_handles_cleared: if clear_retired_handles {
            retired_handles_count
        } else {
            0
        },
        cleared_handles_exhausted: clear_retired_handles && handles_exhausted_at_unix.is_some(),
        registry_synced,
        owner_key_custody,
    })
}

/// Plans and executes a full forward-only `RotateOwner` recovery transition for `pen_slug` using
/// the offline 24-word [`RecoveryPhrase`] (`D-106`).
#[allow(clippy::too_many_arguments)]
pub async fn recover_rotate_owner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    phrase: &RecoveryPhrase,
    policy: RecoveryRevocationPolicy,
    authority_log_override: Option<&Path>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let plan = plan_recover_rotate_owner(
        store,
        pen_slug,
        phrase,
        policy,
        authority_log_override,
        offline,
        allow_insecure_http,
    )
    .await?;
    execute_recover_rotate_owner(store, keychain, phrase, plan).await
}

/// Mints and self-verifies a 90-day recovery-signed [`FreshnessAttestation`] (`M1`)
/// for `state`'s active `(group_id, owner_epoch, recovery_epoch, head_seq, head_hash)`.
pub fn mint_freshness_attestation_for_state(
    sk_recovery: &Ed25519SecretKey,
    state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    if sk_recovery.public_key() != state.pk_recovery() {
        bail!("this 24-word recovery phrase does not match the pen's active recovery key");
    }
    let expires_at_unix = now_unix
        .checked_add(FRESHNESS_MAX_TTL_SECS)
        .ok_or_else(|| anyhow::anyhow!("FreshnessAttestation expires_at_unix overflow"))?;
    let att = sign_freshness_attestation(
        sk_recovery,
        state.group_id(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.head_seq(),
        state.head_hash().0,
        now_unix,
        expires_at_unix,
    )?;
    state.verify_freshness_attestation(&att, now_unix)?;
    Ok(att)
}

/// Signs and self-verifies both post-`RotateOwner` cutover artifacts against the resulting
/// [`AuthorityState`]:
/// - a fresh 90-day recovery-signed [`FreshnessAttestation`] (`M1`), and
/// - a fresh owner-signed [`PenSlugBinding`] (`R3-ops-2`) under `sk_owner_new` for the new
///   `owner_epoch`.
pub fn sign_rotate_owner_cutover_artifacts(
    sk_recovery: &Ed25519SecretKey,
    sk_owner_new: &Ed25519SecretKey,
    post_rotate_state: &AuthorityState,
    pen_slug: &str,
    now_unix: i64,
) -> anyhow::Result<(FreshnessAttestation, PenSlugBinding)> {
    if sk_owner_new.public_key() != post_rotate_state.pk_owner() {
        bail!("new owner key does not match the pen's active owner key after recovery");
    }
    let att = mint_freshness_attestation_for_state(sk_recovery, post_rotate_state, now_unix)?;
    let binding = sign_pen_slug_binding(
        sk_owner_new,
        post_rotate_state.group_id(),
        post_rotate_state.owner_epoch(),
        pen_slug,
    )?;
    post_rotate_state.verify_pen_slug_binding(&binding)?;
    Ok((att, binding))
}

/// Signs and self-verifies a fresh 90-day [`FreshnessAttestation`] (`M1`) under `sk_recovery_new`
/// immediately after a `RotateRecoveryKey` transition.
pub fn sign_rotate_recovery_freshness(
    sk_recovery_new: &Ed25519SecretKey,
    post_rotate_state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    mint_freshness_attestation_for_state(sk_recovery_new, post_rotate_state, now_unix)
}
