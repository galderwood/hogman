//! Offline recovery-key attestation, zero-downtime surgical `RotateOwner`,
//! blank-machine 24-word recovery, and crash-resumable multi-step recovery
//! execution (`M1`, `R3-ops-2`, `D-106`, `D-134`).

pub mod session;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::recovery::RecoveryDerivedSecrets;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CERT_GRANT_NO_EXPIRY_UNIX, CanonicalCbor, DeviceRecord,
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, FRESHNESS_MAX_TTL_SECS,
    FreshnessAttestation, Gmk, GrantId, GroupId, HybridKemKeyPair, HybridKemPublicKey,
    IssueCertGrantOp, LogOp, MAX_RETIRED_HANDLES, MEMBER_ID_LEN, MemberProfile, PROTOCOL_VERSION,
    PenSlugBinding, RecoveryPhrase, RotateOwnerOp, ShareDefinition, SigAlg,
    SignedDirectorySnapshot, SignedLogEntry, UnsignedLogEntry, compute_key_commit,
    compute_owner_ek_hash, decrypt_recovery_dk, derive_pen_transport_key, encrypt_directory,
    normalize_and_validate_device_name, normalize_member_handle, normalize_member_handle_for_write,
    sign_acme_owner_rotate, sign_acme_root_grant, sign_device_pop,
    sign_epoch_freshness_attestation, sign_freshness_attestation, sign_pen_slug_binding,
    unwrap_gmk, validate_directory_display_str, verify_and_decrypt_host_shares, wrap_gmk,
};

use crate::registry_client::{RecoveryLookupWrap, RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, HotKeychainStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVault, OwnerKeyVaultStore,
    PenClientRecord, PenLifecycleStatus, acquire_state_lock_exclusive, atomic_write_private,
    load_authority_state_from_file_with_pin, load_authority_state_from_user_file_with_pin,
    read_private_file_bounded_readonly, wipe_and_remove_private_file,
};

use super::directory::{
    generate_nonzero_member_id, generate_unique_member_id, publish_directory_with_state,
};
use super::membership::format_device_fingerprint;
use super::sync_reconstruct::{
    decrypt_latest_directory, fetch_entry_checkpoint_pairs, map_canonical_cbor_upgrade_error,
};
use super::{
    apply_pinned_relay_hint, delete_pending_owner_kem_keypair, delete_pending_owner_secret_key,
    load_device_hybrid_kem_opt, load_or_init_master_seed, load_owner_kem_keypair_opt,
    load_owner_secret_key_opt, load_pending_owner_kem_keypair_opt,
    load_pending_owner_secret_key_opt, parse_and_validate_relays, resolve_pen,
    store_device_hybrid_kem, store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk,
    store_pending_owner_kem_keypair, store_pending_owner_secret_key, unix_now_secs,
};

/// Upper bound on persisted `0600` staged recovery continuation JSON (`4 MiB`).
const MAX_STAGED_RECOVERY_BYTES: usize = 4 * 1024 * 1024;

/// Risk signals computed for every surviving active device (clients AND hosts) during
/// recovery planning (`D-134`, `#245`, `#270`, `#272`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDeviceRiskFlag {
    /// Enrolled machine where device was absent from pre-sync local `AuthorityState` or directory.
    UnknownToLocalState,
    /// Uncompacted device admitted in the current `owner_epoch` after Genesis (`seq > 1`).
    RecentCurrentEpoch,
    /// Device admission entry was compacted away by `EmitCheckpoint` (defeats `AddDevice` +
    /// `EmitCheckpoint` evasion).
    CompactedAdmissionUnknown,
    /// Enrolled machine where host holds an active current-epoch `CertGrant` whose `grant_id` was
    /// NOT present in `local_pre_sync_state.active_grants()`, or where the local pre-sync
    /// authority log is missing/unreadable on an enrolled machine (fail-closed; catches thief
    /// `SetDeviceHost(true)` + `IssueCertGrant` promotion of an already-known synced device, both
    /// uncompacted and across `EmitCheckpoint` compaction because `CheckpointBlob.active_grants`
    /// preserves exact `GrantId`s).
    UnknownCertGrant,
    /// Blank-machine recovery has no local pre-sync baseline (`default_revoke = true`).
    BlankMachineNoBaseline,
    /// Directory is unavailable (compacted pre-upgrade pen with `recovery_wrap == None` or
    /// unreadable directory): pubkey-only degraded mode (`default_revoke = true` for EVERY device).
    DegradedDirectoryUnavailable,
}

/// Human-readable + forensic device summary reported during `hogman pen recover` planning
/// and execution audit output (`D-106`, `D-134`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryDeviceSummary {
    pub device_pubkey: Ed25519PublicKey,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub is_local_device: bool,
    pub is_host: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_at_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_owner_epoch: Option<u64>,
    #[serde(default)]
    pub has_active_cert_grant: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub had_active_shares: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_flags: Vec<RecoveryDeviceRiskFlag>,
    pub default_revoke: bool,
    pub kick_command: String,
}

/// Device revocation policy for forward-only `RotateOwner` (`hogman pen recover`, `D-134`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryRevocationPolicy {
    /// Surgical revocation (`--revoke <pk>...` or `--revoke-none` via empty set):
    /// keeps every currently active device except those explicitly listed in `revoked_devices`.
    Surgical {
        revoked_devices: BTreeSet<Ed25519PublicKey>,
    },
    /// Full theft recovery (`--stolen`):
    /// on an enrolled machine, revokes ALL *other* active devices (keeping the local recovering
    /// device if still active); on a blank machine, revokes 100% of pre-existing active devices.
    Stolen,
}

/// Configuration for blank-machine self-enrollment (`AddDevice` at `seq = N+1`) immediately
/// after `RotateOwner` (`seq = N`) (`D-134`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlankMachineEnrollConfig {
    /// Optional explicit handle. When `None`, automatically inherits the pen owner's own handle
    /// when unambiguous (or defaults to `"owner"` in degraded mode). Never inherits another
    /// member's `(handle, member_id)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    /// Display name for this recovering device.
    pub device_name: String,
    /// When `true`, enroll as client-only (`is_host = false`, no `CertGrant`);
    /// when `false`, enroll as host (`is_host = true` + host `CertGrant`).
    pub client_only: bool,
    /// Optional pen slug override used only in degraded pubkey-only mode when the directory
    /// could not be decrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_override: Option<String>,
    /// Optional pen apex override (defaults to `dev_guard::DEFAULT_PEN_APEX`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_apex_override: Option<String>,
}

/// Execution options for [`execute_recover_rotate_owner_with_options`] (`D-134`).
#[derive(Debug, Clone, Default)]
pub struct RecoveryExecuteOptions {
    /// Surviving active hosts explicitly confirmed to receive immediate fresh host
    /// `CertGrant`s and preserve their `DirectorySnapshot.shares` assignments.
    /// Any surviving host NOT in this set stays active in Layer-0, receives NO new `CertGrant`,
    /// and has its `DirectorySnapshot.shares` entries stripped.
    pub confirmed_surviving_hosts: BTreeSet<Ed25519PublicKey>,
    /// Blank-machine self-enrollment configuration (`AddDevice` at seq `N+1`).
    pub blank_machine_enroll: Option<BlankMachineEnrollConfig>,
    /// Optional password to seal replacement owner keys into `HGO1` bundles.
    pub seal_password: Option<Zeroizing<String>>,
}

/// Fresh host `CertGrant` re-issued during post-`RotateOwner` zero-downtime recovery (`D-134`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReissuedHostGrant {
    pub host_pubkey: Ed25519PublicKey,
    pub grant_id: GrantId,
    pub expires_at_unix: i64,
    pub entry_seq: u64,
}

/// Crash-resumable staged recovery continuation state persisted at `0600` under
/// `<state_dir>/pending/<group_id>-recover.json` BEFORE submitting `RotateOwner` (seq `N`),
/// and zero-wiped only after all post-rotation steps (`AddDevice`, `IssueCertGrant`,
/// `PUT /directory`, local host shares republish) succeed (`D-134`, `#270` §2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedRecoveryState {
    pub group_id: GroupId,
    pub target_owner_epoch: u64,
    pub rotate_seq: u64,
    pub pen_slug: String,
    pub pen_apex: String,
    pub registry_url: Url,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
    pub is_blank_machine: bool,
    pub degraded_pubkey_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_rotation_directory: Option<DirectorySnapshot>,
    pub confirmed_surviving_hosts: BTreeSet<Ed25519PublicKey>,
    pub clear_retired_handles: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blank_machine_enroll: Option<BlankMachineEnrollConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_inheritable_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_inheritable_member_id: Option<[u8; MEMBER_ID_LEN]>,
    pub seal_owner_vault: bool,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_grants_count: usize,
    pub local_device_already_revoked: bool,
    pub stripped_relay_urls: Vec<String>,
}

/// Result of planning forward-only `RotateOwner` ownership recovery (`plan_recover_rotate_owner`
/// or `plan_blank_machine_recovery`) BEFORE any keygen, signing, registry mutation, or local
/// store/keychain write (`D-106`, `D-134`).
#[derive(Debug, Clone)]
pub struct RecoverRotateOwnerPlan {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub is_blank_machine: bool,
    pub degraded_pubkey_only: bool,
    pub has_staged_resume: bool,
    pub owner_inheritable_handle: Option<String>,
    pub owner_inheritable_member_id: Option<[u8; MEMBER_ID_LEN]>,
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
    pub surviving_hosts: Vec<RecoveryDeviceSummary>,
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
    rec: Option<PenClientRecord>,
    local_pre_sync_state: Option<AuthorityState>,
    local_pre_sync_dir: Option<DirectorySnapshot>,
    remote_host_shares: BTreeMap<Ed25519PublicKey, Vec<String>>,
    registry_url: Url,
    pinned_relay_url: String,
    allowed_relay_urls: Vec<String>,
    pen_apex: String,
    prev_dir: Option<DirectorySnapshot>,
    revoked_set: BTreeSet<Ed25519PublicKey>,
    surviving_devices: BTreeMap<Ed25519PublicKey, DeviceRecord>,
    offline: bool,
    allow_insecure_http: bool,
    staged_resume: Option<StagedRecoveryState>,
}

impl RecoverRotateOwnerPlan {
    /// Returns the matching staged recovery continuation state if an interrupted recovery at
    /// `state.owner_epoch()` was detected on disk (`D-134`).
    pub fn staged_resume(&self) -> Option<&StagedRecoveryState> {
        self.staged_resume.as_ref()
    }

    /// Recomputes revocation selection, surviving hosts, risk summaries, and cleanup previews
    /// under a different [`RecoveryRevocationPolicy`] strictly in memory with ZERO extra
    /// network round-trips (preserving single-use blank-machine lookup challenges).
    pub fn with_policy(&self, policy: RecoveryRevocationPolicy) -> anyhow::Result<Self> {
        build_plan_from_context(PlanBuildContext {
            state: self.state.clone(),
            rec: self.rec.clone(),
            local_pre_sync_state: self.local_pre_sync_state.clone(),
            local_pre_sync_dir: self.local_pre_sync_dir.clone(),
            remote_host_shares: self.remote_host_shares.clone(),
            registry_url: self.registry_url.clone(),
            pinned_relay_url: self.pinned_relay_url.clone(),
            allowed_relay_urls: self.allowed_relay_urls.clone(),
            pen_slug: self.pen_slug.clone(),
            pen_apex: self.pen_apex.clone(),
            prev_dir: self.prev_dir.clone(),
            degraded_pubkey_only: self.degraded_pubkey_only,
            is_blank_machine: self.is_blank_machine,
            policy,
            clear_retired_handles: self.clear_retired_handles,
            offline: self.offline,
            allow_insecure_http: self.allow_insecure_http,
            staged_resume: self.staged_resume.clone(),
        })
    }
}

/// Post-rotation context returned by `*_core` recovery entrypoints before clearing staged
/// recovery state so desktop callers (`hogman-host-ops`) can run immediate local host-share
/// republish before calling [`clear_staged_recovery`].
#[derive(Debug)]
pub struct RecoveryPostRepublishContext {
    pub group_id: GroupId,
    pub state: AuthorityState,
    pub registry_url: Url,
    pub allow_insecure_http: bool,
    pub should_republish_local_host_shares: bool,
}

/// Result of executing forward-only `RotateOwner` ownership recovery (`hogman pen recover`),
/// rotating both `sk_owner` and `owner_kem` (`owner_dk` / `owner_ek`), revoking old-epoch
/// `CertGrant`s, optionally enrolling a blank machine (`AddDevice` at seq `N+1`), re-issuing
/// fresh 90-day `CertGrant`s to confirmed surviving hosts, rebuilding and publishing the
/// clean `DirectorySnapshot`, and immediately republishing local host shares when applicable.
#[derive(Debug, Clone, Serialize)]
pub struct RecoverRotateOwnerOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub previous_owner_epoch: u64,
    pub new_owner_epoch: u64,
    pub pk_owner_new: Ed25519PublicKey,
    pub owner_ek_hash_hex: String,
    pub entry_seq: u64,
    pub final_head_seq: u64,
    pub gmk_epoch: u64,
    pub directory_seq: u64,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_device_summaries: Vec<RecoveryDeviceSummary>,
    pub kept_devices: Vec<Ed25519PublicKey>,
    pub kept_device_summaries: Vec<RecoveryDeviceSummary>,
    pub already_revoked_devices: Vec<Ed25519PublicKey>,
    pub revoked_grants_count: usize,
    pub reissued_grants: Vec<ReissuedHostGrant>,
    pub preserved_share_names: Vec<String>,
    pub stripped_directory_members: usize,
    pub stripped_directory_shares: usize,
    pub stripped_share_names: Vec<String>,
    pub stripped_relay_overrides: bool,
    pub stripped_relay_urls: Vec<String>,
    pub local_device_already_revoked: bool,
    pub local_device_survives: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blank_machine_enrolled_device: Option<Ed25519PublicKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blank_machine_add_device_seq: Option<u64>,
    pub local_host_shares_republished: bool,
    pub resumed_from_staged_recovery: bool,
    pub degraded_pubkey_only: bool,
    pub retired_handles_cleared: usize,
    pub cleared_handles_exhausted: bool,
    pub registry_synced: bool,
    pub owner_key_custody: String,
}

// ---------------------------------------------------------------------------
// Staged crash-resume persistence (`<state_dir>/pending/<gid>-recover.json`, 0600)
// ---------------------------------------------------------------------------

fn staged_recovery_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    root_dir
        .join("pending")
        .join(format!("{}-recover.json", group_id.to_hex()))
}

fn write_staged_recovery_locked(
    root_dir: &Path,
    staged: &StagedRecoveryState,
) -> crate::Result<()> {
    let encoded = serde_json::to_vec_pretty(staged).map_err(|err| {
        crate::CliError::Config(format!("failed serializing staged recovery state: {err}"))
    })?;
    atomic_write_private(&staged_recovery_path(root_dir, &staged.group_id), &encoded)
}

/// Loads any persisted `0600` staged recovery continuation state for `group_id`.
pub fn load_staged_recovery(
    state_dir: &Path,
    group_id: &GroupId,
) -> anyhow::Result<Option<StagedRecoveryState>> {
    let path = staged_recovery_path(state_dir, group_id);
    let Some(bytes) = read_private_file_bounded_readonly(&path, MAX_STAGED_RECOVERY_BYTES)? else {
        return Ok(None);
    };
    let parsed: StagedRecoveryState = serde_json::from_slice(&bytes)
        .map_err(|err| anyhow::anyhow!("corrupt staged recovery continuation state: {err}"))?;
    if parsed.group_id != *group_id {
        bail!("staged recovery continuation state group_id mismatch");
    }
    Ok(Some(parsed))
}

/// Zero-wipes and deletes any persisted staged recovery continuation state for `group_id`.
pub fn clear_staged_recovery(state_dir: &Path, group_id: &GroupId) -> anyhow::Result<()> {
    wipe_and_remove_private_file(&staged_recovery_path(state_dir, group_id))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Forensic device summaries, 5+1 risk signals & owner handle inheritance
// ---------------------------------------------------------------------------

fn find_device_admission_meta(
    state: &AuthorityState,
    pk: &Ed25519PublicKey,
) -> (Option<u64>, Option<u64>) {
    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        let matched = match &entry.body.op {
            LogOp::Genesis(g) => g.initial_device_pubkey == *pk,
            LogOp::AddDevice(a) => a.device_pubkey == *pk,
            LogOp::Relink(r) => r.new_device_pubkey == *pk,
            _ => false,
        };
        if matched {
            return (Some(entry.body.seq), Some(entry.body.owner_epoch));
        }
    }
    (None, None)
}

/// Collects all non-revoked current-epoch `CertGrant` IDs held by active host `pk`
/// (intentionally inspecting `state.active_grants()` directly so `has_active_cert_grant` and
/// the `UnknownCertGrant` signal still fire even when a thief froze or pending-deleted the pen).
fn active_current_epoch_grant_ids_including_halted(
    state: &AuthorityState,
    pk: &Ed25519PublicKey,
) -> Vec<GrantId> {
    if !state.is_host_active(pk) {
        return Vec::new();
    }
    state
        .active_grants()
        .iter()
        .filter(|(gid, grant)| {
            !state.revoked_grants().contains(*gid)
                && grant.host_pubkey == *pk
                && grant.owner_epoch == state.owner_epoch()
        })
        .map(|(gid, _)| *gid)
        .collect()
}

fn collect_device_active_shares(
    pk: &Ed25519PublicKey,
    prev_dir: Option<&DirectorySnapshot>,
    local_rec: Option<&PenClientRecord>,
    remote_host_shares: &BTreeMap<Ed25519PublicKey, Vec<String>>,
) -> Vec<String> {
    let mut slugs = BTreeSet::new();
    if let Some(dir) = prev_dir {
        for def in dir.shares.values() {
            if def.host_pubkey == *pk
                && validate_directory_display_str("share.share_slug", &def.share_slug).is_ok()
            {
                slugs.insert(def.share_slug.clone());
            }
        }
    }
    if let Some(rec) = local_rec
        && let Some(cached) = rec.cached_host_shares.get(pk)
    {
        for entry in cached {
            if entry.validate().is_ok() {
                slugs.insert(entry.slug.clone());
            }
        }
    }
    if let Some(remote) = remote_host_shares.get(pk) {
        for slug in remote {
            slugs.insert(slug.clone());
        }
    }
    slugs.into_iter().collect()
}

/// Determines the pen owner's own `(normalized_handle, member_id)` STRICTLY from the pen's
/// verified Genesis device (following any uncompacted `Relink` chain from `Genesis.initial_device_pubkey`)
/// inside `prev_dir`. Returns `(None, None)` whenever ambiguous — NEVER returns another member's handle.
fn determine_owner_inheritable_identity(
    state: &AuthorityState,
    prev_dir: Option<&DirectorySnapshot>,
) -> (Option<String>, Option<[u8; MEMBER_ID_LEN]>) {
    let Some(dir) = prev_dir else {
        return (None, None);
    };
    let Some(genesis_entry) = state.entry(1) else {
        return (None, None);
    };
    let LogOp::Genesis(ref g) = genesis_entry.body.op else {
        return (None, None);
    };

    let mut owner_dev_pk = g.initial_device_pubkey;
    for seq in 2..=state.head_seq() {
        if let Some(entry) = state.entry(seq)
            && let LogOp::Relink(ref r) = entry.body.op
            && r.old_device_pubkey == owner_dev_pk
        {
            owner_dev_pk = r.new_device_pubkey;
        }
    }

    let Some(profile) = dir.members.get(&owner_dev_pk) else {
        return (None, None);
    };
    let Ok(norm_handle) = normalize_member_handle(&profile.handle) else {
        return (None, None);
    };
    if validate_directory_display_str("member.handle", &profile.handle).is_err() {
        return (None, None);
    }
    (Some(norm_handle), profile.member_id)
}

#[allow(clippy::too_many_arguments)]
fn build_device_summary(
    pk: Ed25519PublicKey,
    state: &AuthorityState,
    local_device_pubkey: Option<Ed25519PublicKey>,
    local_pre_sync_state: Option<&AuthorityState>,
    local_pre_sync_dir: Option<&DirectorySnapshot>,
    local_rec: Option<&PenClientRecord>,
    prev_dir: Option<&DirectorySnapshot>,
    remote_host_shares: &BTreeMap<Ed25519PublicKey, Vec<String>>,
    pen_slug: &str,
    is_blank_machine: bool,
    degraded_pubkey_only: bool,
) -> RecoveryDeviceSummary {
    let is_local_device = local_device_pubkey == Some(pk);
    let is_host = state.is_host_active(&pk);
    let (admitted_at_seq, admitted_owner_epoch) = find_device_admission_meta(state, &pk);
    let active_grant_ids = active_current_epoch_grant_ids_including_halted(state, &pk);
    let has_active_cert_grant = !active_grant_ids.is_empty();

    let (handle, device_name, had_active_shares) = if degraded_pubkey_only {
        (None, None, Vec::new())
    } else {
        let profile = prev_dir.and_then(|d| d.members.get(&pk));
        let h = profile
            .map(|p| p.handle.clone())
            .filter(|v| validate_directory_display_str("member.handle", v).is_ok());
        let n = profile
            .map(|p| p.device_name.clone())
            .filter(|v| validate_directory_display_str("member.device_name", v).is_ok());
        let shares = collect_device_active_shares(&pk, prev_dir, local_rec, remote_host_shares);
        (h, n, shares)
    };

    let mut risk_flags = Vec::new();

    // Signal 1: UnknownToLocalState (enrolled machine baseline check).
    if !is_blank_machine && !is_local_device {
        let known_in_state =
            local_pre_sync_state.is_some_and(|st| st.active_devices().contains_key(&pk));
        let known_in_dir = local_pre_sync_dir.is_some_and(|d| d.members.contains_key(&pk));
        let unknown = match (local_pre_sync_state, local_pre_sync_dir) {
            (Some(_), Some(_)) => !known_in_state || !known_in_dir,
            (Some(_), None) => !known_in_state,
            (None, Some(_)) => !known_in_dir,
            (None, None) => true,
        };
        if unknown {
            risk_flags.push(RecoveryDeviceRiskFlag::UnknownToLocalState);
        }
    }

    // Signal 2: RecentCurrentEpoch (uncompacted admission in current owner_epoch after Genesis).
    if admitted_owner_epoch == Some(state.owner_epoch()) && admitted_at_seq.is_some_and(|s| s > 1) {
        risk_flags.push(RecoveryDeviceRiskFlag::RecentCurrentEpoch);
    }

    // Signal 3: CompactedAdmissionUnknown (defeats thief AddDevice + EmitCheckpoint evasion).
    if admitted_at_seq.is_none() && state.checkpoint().is_some() {
        risk_flags.push(RecoveryDeviceRiskFlag::CompactedAdmissionUnknown);
    }

    // Signal 4: UnknownCertGrant (enrolled machine baseline check; survives EmitCheckpoint
    // compaction because CheckpointBlob.active_grants preserves exact GrantIds).
    // Fails closed if the local pre-sync authority log is missing or unreadable on an enrolled
    // machine and the device holds any active CertGrant.
    if !is_blank_machine && has_active_cert_grant {
        let has_unknown_grant = match local_pre_sync_state {
            Some(pre_state) => active_grant_ids
                .iter()
                .any(|gid| !pre_state.active_grants().contains_key(gid)),
            None => true,
        };
        if has_unknown_grant {
            risk_flags.push(RecoveryDeviceRiskFlag::UnknownCertGrant);
        }
    }

    // Signal 5: BlankMachineNoBaseline.
    if is_blank_machine {
        risk_flags.push(RecoveryDeviceRiskFlag::BlankMachineNoBaseline);
    }

    // Signal 6: DegradedDirectoryUnavailable.
    if degraded_pubkey_only {
        risk_flags.push(RecoveryDeviceRiskFlag::DegradedDirectoryUnavailable);
    }

    let default_revoke = if degraded_pubkey_only {
        // Degraded pubkey-only mode defaults EVERY surviving device to revoke.
        true
    } else if is_blank_machine {
        // Blank machine has no local baseline -> every flagged device defaults to revoke.
        !risk_flags.is_empty()
    } else if is_local_device {
        false
    } else {
        risk_flags.iter().any(|f| {
            matches!(
                f,
                RecoveryDeviceRiskFlag::UnknownToLocalState
                    | RecoveryDeviceRiskFlag::CompactedAdmissionUnknown
                    | RecoveryDeviceRiskFlag::UnknownCertGrant
            )
        })
    };

    let kick_command = if pen_slug.is_empty() {
        format!("hogman kick {}", pk.to_hex())
    } else {
        format!("hogman kick {} --pen {}", pk.to_hex(), pen_slug)
    };

    RecoveryDeviceSummary {
        device_pubkey: pk,
        fingerprint: format_device_fingerprint(&pk),
        handle,
        device_name,
        is_local_device,
        is_host,
        admitted_at_seq,
        admitted_owner_epoch,
        has_active_cert_grant,
        had_active_shares,
        risk_flags,
        default_revoke,
        kick_command,
    }
}

fn resolve_recovery_devices(
    state: &AuthorityState,
    local_device_pubkey: Option<Ed25519PublicKey>,
    policy: &RecoveryRevocationPolicy,
) -> anyhow::Result<(
    BTreeSet<Ed25519PublicKey>,
    Vec<Ed25519PublicKey>,
    Vec<Ed25519PublicKey>,
)> {
    let already_revoked: Vec<Ed25519PublicKey> = state.revoked_pubkeys().iter().copied().collect();
    match policy {
        RecoveryRevocationPolicy::Surgical { revoked_devices } => {
            for pk in revoked_devices {
                pk.validate()?;
                if !state.active_devices().contains_key(pk)
                    && !state.revoked_pubkeys().contains(pk)
                {
                    bail!(
                        "cannot revoke {}: device is not a member of this pen",
                        pk.to_hex()
                    );
                }
            }
            let revoked = revoked_devices.clone();
            let kept = state
                .active_devices()
                .keys()
                .copied()
                .filter(|pk| !revoked.contains(pk))
                .collect();
            Ok((revoked, kept, already_revoked))
        }
        RecoveryRevocationPolicy::Stolen => {
            let mut revoked = BTreeSet::new();
            let mut kept = Vec::new();
            for &pk in state.active_devices().keys() {
                if local_device_pubkey == Some(pk) {
                    kept.push(pk);
                } else {
                    revoked.insert(pk);
                }
            }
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
    local_rec: Option<&PenClientRecord>,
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
        Url::parse(raw)
            .map(|u| u.as_str().trim_end_matches('/').to_owned())
            .unwrap_or_else(|_| raw.trim_end_matches('/').to_owned())
    };
    if let Some(prev) = prev_dir {
        for url in &prev.allowed_relay_urls {
            relay_set.insert(normalize_relay(url));
        }
    }
    if let Some(rec) = local_rec {
        for url in &rec.owner_signed_relay_urls {
            relay_set.insert(normalize_relay(url.as_str()));
        }
    }
    let stripped_relay_urls: Vec<String> = relay_set.into_iter().collect();

    DirectoryCleanupSummary {
        stripped_members,
        stripped_share_names,
        stripped_relay_urls,
    }
}

// ---------------------------------------------------------------------------
// Strict fail-closed GMK recovery & directory/host-shares hydration
// ---------------------------------------------------------------------------

enum RecoveredGmkOutcome {
    Unwrapped(Gmk),
    UnavailablePreUpgradeCompacted,
}

/// Decrypts `dk_recovery` locally (ALWAYS fail-closed) and unwraps the current `GMK` from
/// either an uncompacted Layer-0 `recovery_wrap` OR `lookup_wrap` — ALWAYS verifying the
/// unwrapped `GMK` against `state.key_commit()`.
///
/// - If `lookup_wrap` is `Some` and has mismatched `(owner_epoch, gmk_epoch)`, fails `unwrap_gmk`,
///   or fails `state.key_commit()` verification -> **FAILS CLOSED** immediately (never degrades
///   silently on a stale or tampered wrap).
/// - Returns `UnavailablePreUpgradeCompacted` ONLY when no wrap exists in Layer-0 for
///   `(state.owner_epoch(), state.gmk_epoch())` AND `lookup_wrap` is `None`.
fn recover_current_gmk_strict(
    state: &AuthorityState,
    derived: &RecoveryDerivedSecrets,
    lookup_wrap: Option<&RecoveryLookupWrap>,
) -> anyhow::Result<RecoveredGmkOutcome> {
    let dk_recovery = decrypt_recovery_dk(
        derived.kek_recovery(),
        &state.group_id(),
        state.recovery_epoch(),
        &state.pk_recovery(),
        state.ek_recovery(),
        state.enc_dk_recovery(),
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "failed decrypting Layer-0 recovery decryption key (enc_dk_recovery): {err}"
        )
    })?;

    let mut layer0_gmk: Option<Gmk> = None;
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
        let gmk = unwrap_gmk(
            recovery_wrap,
            &dk_recovery,
            &state.group_id(),
            entry.body.owner_epoch,
            gmk_epoch,
            &state.pk_recovery(),
            key_commit,
        )
        .map_err(|err| {
            anyhow::anyhow!(
                "failed unwrapping Layer-0 recovery_wrap at seq {seq}: {err}"
            )
        })?;
        let computed = compute_key_commit(
            &state.group_id(),
            state.owner_epoch(),
            state.gmk_epoch(),
            &gmk,
        );
        if !computed.ct_eq(&state.key_commit()) {
            bail!(
                "unwrapped Layer-0 recovery_wrap at seq {seq} failed key_commit verification against authority state"
            );
        }
        layer0_gmk = Some(gmk);
        break;
    }

    if let Some(meta) = lookup_wrap {
        if meta.owner_epoch != state.owner_epoch() || meta.gmk_epoch != state.gmk_epoch() {
            bail!(
                "registry lookup recovery_wrap epoch (owner_epoch={}, gmk_epoch={}) does not match verified authority log head (owner_epoch={}, gmk_epoch={}); refusing stale or mismatched wrap",
                meta.owner_epoch,
                meta.gmk_epoch,
                state.owner_epoch(),
                state.gmk_epoch()
            );
        }
        let gmk = unwrap_gmk(
            &meta.wrapped_gmk,
            &dk_recovery,
            &state.group_id(),
            state.owner_epoch(),
            state.gmk_epoch(),
            &state.pk_recovery(),
            &state.key_commit(),
        )
        .map_err(|err| {
            anyhow::anyhow!(
                "registry lookup recovery_wrap failed unwrap_gmk verification (possible tampered or stale wrap): {err}"
            )
        })?;
        let computed = compute_key_commit(
            &state.group_id(),
            state.owner_epoch(),
            state.gmk_epoch(),
            &gmk,
        );
        if !computed.ct_eq(&state.key_commit()) {
            bail!(
                "registry lookup recovery_wrap failed key_commit verification against verified authority state"
            );
        }
        return Ok(RecoveredGmkOutcome::Unwrapped(gmk));
    }

    match layer0_gmk {
        Some(gmk) => Ok(RecoveredGmkOutcome::Unwrapped(gmk)),
        None => Ok(RecoveredGmkOutcome::UnavailablePreUpgradeCompacted),
    }
}

struct HydratedRecoveryContext {
    prev_dir: Option<DirectorySnapshot>,
    remote_host_shares: BTreeMap<Ed25519PublicKey, Vec<String>>,
    degraded_pubkey_only: bool,
}

async fn hydrate_recovery_context(
    state: &AuthorityState,
    derived: &RecoveryDerivedSecrets,
    local_rec: Option<&PenClientRecord>,
    client_opt: Option<&RegistryClient>,
    lookup_wrap: Option<&RecoveryLookupWrap>,
) -> anyhow::Result<HydratedRecoveryContext> {
    let gmk_outcome = recover_current_gmk_strict(state, derived, lookup_wrap)?;
    let same_epoch = local_rec
        .is_some_and(|r| (state.owner_epoch(), state.gmk_epoch()) == (r.owner_epoch, r.gmk_epoch));

    let mut remote_host_shares: BTreeMap<Ed25519PublicKey, Vec<String>> = BTreeMap::new();
    let mut prev_dir: Option<DirectorySnapshot> = None;

    if let RecoveredGmkOutcome::Unwrapped(ref gmk) = gmk_outcome {
        if let Some(client) = client_opt {
            // Fetch out-of-log directory when available; propagate tamper/CBOR errors fail-closed.
            match client
                .get_directory(&state.group_id(), derived.sk_recovery())
                .await
            {
                Ok(Some(cbor)) => {
                    let signed = SignedDirectorySnapshot::from_canonical_cbor(&cbor)
                        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
                    let snap = signed
                        .verify_and_decrypt(
                            &state.group_id(),
                            &state.pk_owner(),
                            state.owner_epoch(),
                            state.gmk_epoch(),
                            gmk,
                        )
                        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
                    let prefer_remote = local_rec.is_none_or(|r| {
                        r.directory.is_none() || !same_epoch || signed.body.dir_seq > r.directory_seq
                    });
                    if prefer_remote {
                        prev_dir = Some(snap);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    // On frozen/pending-delete pens the registry may return 403/423 on /directory;
                    // fall back cleanly to inline directory or local record.
                    tracing::debug!(
                        group_id = %state.group_id().to_hex(),
                        %err,
                        "GET /directory unavailable during recovery planning; checking inline directory"
                    );
                }
            }

            // Best-effort fetch of active hosts' SignedHostShares to enrich `had_active_shares`.
            if let Ok(list) = client
                .get_host_shares(derived.sk_recovery(), &state.group_id())
                .await
            {
                for item in list.hosts {
                    if !state.is_host_active(&item.host_pubkey) {
                        continue;
                    }
                    if let Ok(payload) = verify_and_decrypt_host_shares(
                        gmk,
                        &state.group_id(),
                        &item.host_pubkey,
                        &item.signed,
                    ) && payload.gmk_epoch == state.gmk_epoch()
                    {
                        let slugs: Vec<String> = payload
                            .shares
                            .into_iter()
                            .filter(|e| e.validate().is_ok())
                            .map(|e| e.slug)
                            .collect();
                        if !slugs.is_empty() {
                            remote_host_shares.insert(item.host_pubkey, slugs);
                        }
                    }
                }
            }
        }

        if prev_dir.is_none()
            && local_rec.is_none_or(|r| r.directory.is_none() || !same_epoch)
            && let Some(inline_dir) = decrypt_latest_directory(state, gmk)?
        {
            prev_dir = Some(inline_dir);
        }
    }

    if prev_dir.is_none()
        && let Some(rec) = local_rec
    {
        prev_dir = rec.directory.clone();
    }

    let degraded_pubkey_only = prev_dir.is_none();
    Ok(HydratedRecoveryContext {
        prev_dir,
        remote_host_shares,
        degraded_pubkey_only,
    })
}

// ---------------------------------------------------------------------------
// Directory construction helpers (RotateOwner inline + final PUT /directory)
// ---------------------------------------------------------------------------

fn remove_devices_and_retire_except(
    snap: &mut DirectorySnapshot,
    revoked_pks: &[Ed25519PublicKey],
    skip_retire_norm_handle: Option<&str>,
    now_unix: i64,
) {
    let phase_b = snap.uses_phase_b_identity();
    let mut removed_handles: BTreeMap<String, [u8; MEMBER_ID_LEN]> = BTreeMap::new();
    for pk in revoked_pks {
        if let Some(profile) = snap.members.remove(pk)
            && phase_b
            && let Some(member_id) = profile.member_id
            && member_id != [0u8; MEMBER_ID_LEN]
            && let Ok(norm_handle) = normalize_member_handle(&profile.handle)
        {
            removed_handles.entry(norm_handle).or_insert(member_id);
        }
    }
    if !phase_b || removed_handles.is_empty() {
        return;
    }
    let remaining_handles: BTreeSet<String> = snap
        .members
        .values()
        .filter_map(|p| normalize_member_handle(&p.handle).ok())
        .collect();
    for (norm_handle, member_id) in removed_handles {
        if skip_retire_norm_handle == Some(norm_handle.as_str()) {
            continue;
        }
        if remaining_handles.contains(&norm_handle)
            || snap.retired_handles.contains_key(&norm_handle)
        {
            continue;
        }
        if snap.retired_handles.len() < MAX_RETIRED_HANDLES {
            snap.retired_handles.insert(norm_handle, member_id);
        } else if snap.handles_exhausted_at_unix.is_none() {
            snap.handles_exhausted_at_unix = Some(now_unix.max(1));
        }
    }
}

/// Builds the clean inline [`DirectorySnapshot`] embedded inside `RotateOwnerOp` at seq `N`.
///
/// - **Phase-B 0-survivor fix (`D-134`):** when `surviving_devices.is_empty()` (blank-machine
///   `--stolen` or enrolled 0-survivor), emits a clean empty `DirectorySnapshot`
///   (`members: {}`, `retired_handles: {}`, `shares: {}`, `pen_slug_binding` + `owner_ek` set)
///   so `validate_identity_invariants()` passes on ALL existing binaries. Full `retired_handles`
///   remain persisted in `StagedRecoveryState` and are restored on `PUT /directory` once the
///   blank machine self-enrolls at seq `N+1`.
/// - When `skip_retire_owner_handle` is `Some(h)` (blank machine revoking the owner's old device
///   while other members survive and reclaiming `h`), does NOT retire `h` inside `RotateOwner.directory`.
#[allow(clippy::too_many_arguments)]
fn build_rotate_owner_inline_directory(
    prev_dir: Option<&DirectorySnapshot>,
    pen_slug: &str,
    surviving_devices: &BTreeMap<Ed25519PublicKey, DeviceRecord>,
    pen_slug_binding: PenSlugBinding,
    owner_ek_new: HybridKemPublicKey,
    clear_retired_handles: bool,
    skip_retire_owner_handle: Option<&str>,
    now_unix: i64,
) -> anyhow::Result<DirectorySnapshot> {
    let pen_name = prev_dir
        .map(|d| d.pen_name.as_str())
        .filter(|n| !n.is_empty() && validate_directory_display_str("pen_name", n).is_ok())
        .unwrap_or(pen_slug)
        .to_owned();
    let members_can_host = prev_dir.is_none_or(|d| d.members_can_host);

    let empty_snapshot = |pen_name: String, binding: PenSlugBinding, ek: HybridKemPublicKey| {
        DirectorySnapshot {
            pen_name,
            pen_slug: pen_slug.to_owned(),
            members: BTreeMap::new(),
            shares: BTreeMap::new(),
            pen_slug_binding: Some(binding),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(ek),
            retired_handles: BTreeMap::new(),
            handles_exhausted_at_unix: None,
            members_can_host,
        }
    };

    if surviving_devices.is_empty() {
        let snap = empty_snapshot(pen_name, pen_slug_binding, owner_ek_new);
        snap.validate_display_fields()?;
        return Ok(snap);
    }

    let snapshot = if let Some(prev) = prev_dir.filter(|d| d.uses_phase_b_identity()) {
        let mut snap = DirectorySnapshot {
            pen_name: pen_name.clone(),
            pen_slug: pen_slug.to_owned(),
            members: prev.members.clone(),
            shares: BTreeMap::new(),
            pen_slug_binding: Some(pen_slug_binding.clone()),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(owner_ek_new.clone()),
            retired_handles: prev.retired_handles.clone(),
            handles_exhausted_at_unix: prev.handles_exhausted_at_unix,
            members_can_host,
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
        remove_devices_and_retire_except(&mut snap, &stripped_pks, skip_retire_owner_handle, now_unix);
        if clear_retired_handles {
            snap.retired_handles.clear();
            snap.handles_exhausted_at_unix = None;
        }
        if snap.members.is_empty() {
            // Surviving active devices had no valid Phase-B profile in prev_dir -> emit clean empty
            // snapshot for seq N so validate_identity_invariants() passes cleanly.
            empty_snapshot(pen_name, pen_slug_binding, owner_ek_new)
        } else {
            snap.validate_display_fields()?;
            snap
        }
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
        let snap = DirectorySnapshot {
            pen_name,
            pen_slug: pen_slug.to_owned(),
            members,
            shares: BTreeMap::new(),
            pen_slug_binding: Some(pen_slug_binding),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(owner_ek_new),
            retired_handles: BTreeMap::new(),
            handles_exhausted_at_unix: None,
            members_can_host,
        };
        snap.validate_display_fields()?;
        snap
    };

    Ok(snapshot)
}

struct ResolvedBlankMachineIdentity {
    handle: String,
    device_name: String,
    member_id: Option<[u8; MEMBER_ID_LEN]>,
    reclaimed_owner_handle: Option<String>,
}

/// Resolves and validates the blank machine's `(handle, member_id, reclaimed_owner_handle)`
/// before any network mutation (`D-134`):
/// - Strictly allows inheriting `(handle, member_id)` ONLY for the pen owner's own handle
///   (`owner_inheritable_handle`), NEVER another member's handle.
/// - Fails closed on any attempt to collide with another active or retired member's handle.
fn resolve_blank_machine_identity(
    enroll_cfg: &BlankMachineEnrollConfig,
    prev_dir: Option<&DirectorySnapshot>,
    surviving_devices: &BTreeMap<Ed25519PublicKey, DeviceRecord>,
    owner_inheritable_handle: Option<&str>,
    owner_inheritable_member_id: Option<[u8; MEMBER_ID_LEN]>,
    clear_retired_handles: bool,
) -> anyhow::Result<ResolvedBlankMachineIdentity> {
    let device_name = normalize_and_validate_device_name(&enroll_cfg.device_name)?;

    let desired_handle = match enroll_cfg.handle.as_deref() {
        Some(raw) => normalize_member_handle_for_write(raw)?,
        None => match owner_inheritable_handle {
            Some(owner_h) => owner_h.to_owned(),
            None => "owner".to_owned(),
        },
    };

    // Collect normalized handles of all surviving OTHER members (and all retired handles).
    let mut surviving_non_owner_handles: BTreeSet<String> = BTreeSet::new();
    let mut existing_retired_handles: BTreeSet<String> = BTreeSet::new();
    let mut all_prev_other_handles: BTreeSet<String> = BTreeSet::new();
    if let Some(prev) = prev_dir {
        for (pk, profile) in &prev.members {
            if let Ok(nh) = normalize_member_handle(&profile.handle)
                && owner_inheritable_handle != Some(nh.as_str())
            {
                all_prev_other_handles.insert(nh.clone());
                if surviving_devices.contains_key(pk) {
                    surviving_non_owner_handles.insert(nh);
                }
            }
        }
        if !clear_retired_handles {
            for h in prev.retired_handles.keys() {
                existing_retired_handles.insert(h.clone());
            }
        }
    }

    let reclaiming_owner_handle = owner_inheritable_handle == Some(desired_handle.as_str());

    if !reclaiming_owner_handle {
        if surviving_non_owner_handles.contains(&desired_handle) {
            bail!(
                "cannot enroll blank machine with handle '@{desired_handle}': handle belongs to another active member (blank-machine recovery may only inherit the pen owner's own handle)"
            );
        }
        if !clear_retired_handles
            && (existing_retired_handles.contains(&desired_handle)
                || all_prev_other_handles.contains(&desired_handle))
        {
            bail!(
                "cannot enroll blank machine with handle '@{desired_handle}': handle belonged to another member and is retired (pass a distinct handle or inherit the owner's handle)"
            );
        }
        if !clear_retired_handles
            && prev_dir.is_some_and(|d| d.handles_exhausted_at_unix.is_some())
        {
            bail!(
                "cannot create a new handle '@{desired_handle}' while retired handles are exhausted; inherit the owner's handle or pass --clear-retired-handles"
            );
        }
    }

    let uses_phase_b = prev_dir.is_some_and(DirectorySnapshot::uses_phase_b_identity);
    let member_id = if reclaiming_owner_handle {
        if uses_phase_b {
            match owner_inheritable_member_id {
                Some(mid) => Some(mid),
                None => Some(generate_unique_member_id(
                    prev_dir.expect("uses_phase_b implies prev_dir"),
                )?),
            }
        } else {
            None
        }
    } else if uses_phase_b {
        Some(generate_unique_member_id(
            prev_dir.expect("uses_phase_b implies prev_dir"),
        )?)
    } else if prev_dir.is_none() || surviving_devices.is_empty() {
        Some(generate_nonzero_member_id()?)
    } else {
        None
    };

    let reclaimed_owner_handle = reclaiming_owner_handle.then(|| desired_handle.clone());
    Ok(ResolvedBlankMachineIdentity {
        handle: desired_handle,
        device_name,
        member_id,
        reclaimed_owner_handle,
    })
}

struct FinalDirectoryBuild {
    snapshot: DirectorySnapshot,
    preserved_share_names: Vec<String>,
    stripped_share_names: Vec<String>,
    stripped_members: usize,
}

#[allow(clippy::too_many_arguments)]
fn build_final_post_rotation_directory(
    staged: &StagedRecoveryState,
    state: &AuthorityState,
    pen_slug_binding: PenSlugBinding,
    owner_ek_new: HybridKemPublicKey,
    blank_machine_profile: Option<(Ed25519PublicKey, MemberProfile, Option<String>)>,
    issued_grants_by_host: &BTreeMap<Ed25519PublicKey, GrantId>,
    now_unix: i64,
) -> anyhow::Result<FinalDirectoryBuild> {
    let prev_dir = staged.pre_rotation_directory.as_ref();
    let pen_name = prev_dir
        .map(|d| d.pen_name.as_str())
        .filter(|n| !n.is_empty() && validate_directory_display_str("pen_name", n).is_ok())
        .unwrap_or(&staged.pen_slug)
        .to_owned();
    let members_can_host = prev_dir.is_none_or(|d| d.members_can_host);
    let skip_retire_handle = blank_machine_profile
        .as_ref()
        .and_then(|(_, _, reclaimed)| reclaimed.as_deref());

    let mut stripped_members = 0usize;
    let mut snap = if let Some(prev) = prev_dir.filter(|d| d.uses_phase_b_identity()) {
        let mut s = DirectorySnapshot {
            pen_name: pen_name.clone(),
            pen_slug: staged.pen_slug.clone(),
            members: prev.members.clone(),
            shares: BTreeMap::new(),
            pen_slug_binding: Some(pen_slug_binding.clone()),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(owner_ek_new.clone()),
            retired_handles: prev.retired_handles.clone(),
            handles_exhausted_at_unix: prev.handles_exhausted_at_unix,
            members_can_host,
        };
        let stripped_pks: Vec<Ed25519PublicKey> = prev
            .members
            .iter()
            .filter_map(|(pk, profile)| {
                let keep = state.active_devices().contains_key(pk)
                    && validate_directory_display_str("member.handle", &profile.handle).is_ok()
                    && validate_directory_display_str("member.device_name", &profile.device_name)
                        .is_ok();
                (!keep).then_some(*pk)
            })
            .collect();
        stripped_members = stripped_pks.len();
        remove_devices_and_retire_except(&mut s, &stripped_pks, skip_retire_handle, now_unix);
        if staged.clear_retired_handles {
            s.retired_handles.clear();
            s.handles_exhausted_at_unix = None;
        }
        s
    } else {
        let mut members = BTreeMap::new();
        if let Some(prev) = prev_dir {
            for (pk, profile) in &prev.members {
                let keep = state.active_devices().contains_key(pk)
                    && validate_directory_display_str("member.handle", &profile.handle).is_ok()
                    && validate_directory_display_str("member.device_name", &profile.device_name)
                        .is_ok();
                if keep {
                    members.insert(*pk, profile.clone());
                } else {
                    stripped_members += 1;
                }
            }
        }
        DirectorySnapshot {
            pen_name,
            pen_slug: staged.pen_slug.clone(),
            members,
            shares: BTreeMap::new(),
            pen_slug_binding: Some(pen_slug_binding),
            allowed_relay_urls: Vec::new(),
            owner_ek: Some(owner_ek_new),
            retired_handles: BTreeMap::new(),
            handles_exhausted_at_unix: None,
            members_can_host,
        }
    };

    if let Some((local_pk, mut profile, reclaimed_handle)) = blank_machine_profile {
        if let Some(ref reclaimed) = reclaimed_handle {
            snap.retired_handles.remove(reclaimed);
        }
        // Keep Phase-A/Phase-B consistency if surviving members exist without member_id.
        let existing_has_phase_a = snap.members.values().any(|m| m.member_id.is_none());
        let existing_has_phase_b = snap.members.values().any(|m| m.member_id.is_some());
        if existing_has_phase_a && !existing_has_phase_b {
            profile.member_id = None;
        } else if (existing_has_phase_b || !snap.retired_handles.is_empty() || snap.handles_exhausted_at_unix.is_some())
            && profile.member_id.is_none()
        {
            profile.member_id = Some(generate_unique_member_id(&snap)?);
        }
        snap.members.insert(local_pk, profile);
    }

    // If zero active members remain (e.g. enrolled 0-survivor recovery with no blank machine),
    // retired_handles / handles_exhausted_at_unix cannot coexist with an empty members map
    // under Phase-B validate_identity_invariants().
    if snap.members.is_empty() {
        snap.retired_handles.clear();
        snap.handles_exhausted_at_unix = None;
    }

    // Preserve prev_dir.shares STRICTLY for confirmed surviving hosts, updating def.grant_id
    // to the freshly issued current-epoch GrantId; strip shares for revoked or unconfirmed hosts!
    let mut preserved_share_names = Vec::new();
    let mut stripped_share_names = Vec::new();
    if let Some(prev) = prev_dir {
        for (share_key, def) in &prev.shares {
            let valid_fields = validate_directory_display_str("share.key", share_key).is_ok()
                && validate_directory_display_str("share.share_slug", &def.share_slug).is_ok()
                && validate_directory_display_str("share.display_name", &def.display_name).is_ok();
            let confirmed_active_host = staged.confirmed_surviving_hosts.contains(&def.host_pubkey)
                && state.is_host_active(&def.host_pubkey);
            if valid_fields && confirmed_active_host {
                let updated_def = ShareDefinition {
                    share_slug: def.share_slug.clone(),
                    display_name: def.display_name.clone(),
                    host_pubkey: def.host_pubkey,
                    grant_id: issued_grants_by_host.get(&def.host_pubkey).copied(),
                };
                snap.shares.insert(share_key.clone(), updated_def);
                preserved_share_names.push(share_key.clone());
            } else {
                stripped_share_names.push(share_key.clone());
            }
        }
    }

    snap.validate_display_fields()?;
    Ok(FinalDirectoryBuild {
        snapshot: snap,
        preserved_share_names,
        stripped_share_names,
        stripped_members,
    })
}

// ---------------------------------------------------------------------------
// Planning helpers (Enrolled + Blank-Machine)
// ---------------------------------------------------------------------------

struct PlanBuildContext {
    state: AuthorityState,
    rec: Option<PenClientRecord>,
    local_pre_sync_state: Option<AuthorityState>,
    local_pre_sync_dir: Option<DirectorySnapshot>,
    remote_host_shares: BTreeMap<Ed25519PublicKey, Vec<String>>,
    registry_url: Url,
    pinned_relay_url: String,
    allowed_relay_urls: Vec<String>,
    pen_slug: String,
    pen_apex: String,
    prev_dir: Option<DirectorySnapshot>,
    degraded_pubkey_only: bool,
    is_blank_machine: bool,
    policy: RecoveryRevocationPolicy,
    clear_retired_handles: bool,
    offline: bool,
    allow_insecure_http: bool,
    staged_resume: Option<StagedRecoveryState>,
}

fn build_plan_from_context(ctx: PlanBuildContext) -> anyhow::Result<RecoverRotateOwnerPlan> {
    let local_device_pubkey = ctx.rec.as_ref().map(|r| r.device_pubkey);
    let (revoked_set, kept_devices, already_revoked_devices) =
        resolve_recovery_devices(&ctx.state, local_device_pubkey, &ctx.policy)?;
    let revoked_grants_count = ctx.state.active_grants().len();

    let surviving_devices: BTreeMap<Ed25519PublicKey, DeviceRecord> = ctx
        .state
        .active_devices()
        .iter()
        .filter(|(pk, _)| !revoked_set.contains(*pk))
        .map(|(pk, dev)| (*pk, dev.clone()))
        .collect();

    let (owner_inheritable_handle, owner_inheritable_member_id) = if ctx.degraded_pubkey_only {
        (None, None)
    } else {
        determine_owner_inheritable_identity(&ctx.state, ctx.prev_dir.as_ref())
    };

    let retired_handles_count = ctx.prev_dir.as_ref().map_or(0, |d| d.retired_handles.len());
    let handles_exhausted_at_unix = ctx
        .prev_dir
        .as_ref()
        .and_then(|d| d.handles_exhausted_at_unix);

    let revoked_devices: Vec<Ed25519PublicKey> = revoked_set.iter().copied().collect();
    let make_summary = |pk: Ed25519PublicKey| {
        build_device_summary(
            pk,
            &ctx.state,
            local_device_pubkey,
            ctx.local_pre_sync_state.as_ref(),
            ctx.local_pre_sync_dir.as_ref(),
            ctx.rec.as_ref(),
            ctx.prev_dir.as_ref(),
            &ctx.remote_host_shares,
            &ctx.pen_slug,
            ctx.is_blank_machine,
            ctx.degraded_pubkey_only,
        )
    };
    let revoked_device_summaries: Vec<RecoveryDeviceSummary> =
        revoked_devices.iter().copied().map(make_summary).collect();
    let kept_device_summaries: Vec<RecoveryDeviceSummary> =
        kept_devices.iter().copied().map(make_summary).collect();
    let surviving_hosts: Vec<RecoveryDeviceSummary> = kept_device_summaries
        .iter()
        .filter(|d| d.is_host)
        .cloned()
        .collect();

    let cleanup =
        summarize_directory_cleanup(ctx.prev_dir.as_ref(), ctx.rec.as_ref(), &surviving_devices);
    let local_device_already_revoked = local_device_pubkey
        .is_some_and(|pk| ctx.state.revoked_pubkeys().contains(&pk));
    let local_device_survives = local_device_pubkey
        .is_some_and(|pk| surviving_devices.contains_key(&pk));

    let previous_owner_epoch = ctx.state.owner_epoch();
    let new_owner_epoch = previous_owner_epoch
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("owner_epoch overflow"))?;
    let next_gmk_epoch = ctx
        .state
        .gmk_epoch()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("gmk_epoch overflow"))?;
    let next_seq = ctx
        .state
        .head_seq()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("head_seq overflow"))?;

    let has_staged_resume = ctx
        .staged_resume
        .as_ref()
        .is_some_and(|s| s.target_owner_epoch == ctx.state.owner_epoch());

    Ok(RecoverRotateOwnerPlan {
        group_id: ctx.state.group_id(),
        pen_slug: ctx.pen_slug,
        is_blank_machine: ctx.is_blank_machine,
        degraded_pubkey_only: ctx.degraded_pubkey_only,
        has_staged_resume,
        owner_inheritable_handle,
        owner_inheritable_member_id,
        previous_owner_epoch,
        new_owner_epoch,
        next_seq,
        next_gmk_epoch,
        cancels_pending_delete: ctx.state.is_pending_delete(),
        unfreezes_equivocation: ctx.state.is_frozen(),
        revoked_devices,
        revoked_device_summaries,
        kept_devices,
        kept_device_summaries,
        surviving_hosts,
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
        clear_retired_handles: ctx.clear_retired_handles,
        state: ctx.state,
        rec: ctx.rec,
        local_pre_sync_state: ctx.local_pre_sync_state,
        local_pre_sync_dir: ctx.local_pre_sync_dir,
        remote_host_shares: ctx.remote_host_shares,
        registry_url: ctx.registry_url,
        pinned_relay_url: ctx.pinned_relay_url,
        allowed_relay_urls: ctx.allowed_relay_urls,
        pen_apex: ctx.pen_apex,
        prev_dir: ctx.prev_dir,
        revoked_set,
        surviving_devices,
        offline: ctx.offline,
        allow_insecure_http: ctx.allow_insecure_http,
        staged_resume: ctx.staged_resume,
    })
}

fn reconstruct_verified_state_for_enrolled_recovery(
    rec: &PenClientRecord,
    pairs: Vec<(SignedLogEntry, Option<hogman_dag::CheckpointBlob>)>,
    expected_pk_recovery: &Ed25519PublicKey,
) -> anyhow::Result<AuthorityState> {
    if pairs.is_empty() {
        bail!("registry returned zero authority log entries");
    }
    let min_owner_epoch = rec.min_owner_epoch.max(1);
    let latest_cp_idx = pairs
        .iter()
        .enumerate()
        .skip(1)
        .rfind(|(_, (e, b))| matches!(e.body.op, LogOp::EmitCheckpoint(_)) && b.is_some())
        .map(|(i, _)| i);

    let st = if let Some(cp_idx) = latest_cp_idx {
        let mut full_spine = Vec::with_capacity(1 + cp_idx);
        full_spine.push(pairs[0].0.clone());
        full_spine.extend(
            pairs[1..cp_idx]
                .iter()
                .filter(|(e, _)| e.body.op.is_spine_op())
                .map(|(e, _)| e.clone()),
        );
        let (cp_entry, cp_blob_opt) = &pairs[cp_idx];
        let cp_blob = cp_blob_opt
            .as_ref()
            .expect("checkpoint blob checked present");
        let tail = &pairs[cp_idx + 1..];
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(cp_entry),
            Some(cp_blob),
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            min_owner_epoch,
            tail,
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
    } else {
        let spine = vec![pairs[0].0.clone()];
        let tail = &pairs[1..];
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &spine,
            None,
            None,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            min_owner_epoch,
            tail,
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
    };

    if st.group_id() != rec.group_id {
        bail!("synced authority log group_id does not match pinned pen record");
    }
    if st.pk_recovery() != *expected_pk_recovery {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'; check word order and spelling (each pen has its own recovery phrase)",
            rec.pen_slug
        );
    }
    if rec.head_seq > 0 && st.head_seq() < rec.head_seq {
        bail!(
            "authority log rollback detected: incoming head_seq {} < pinned head_seq {}",
            st.head_seq(),
            rec.head_seq
        );
    }
    if let Some(pin_sig) = rec.min_sig_alg
        && st.min_sig_alg() < pin_sig
    {
        bail!("authority log min_sig_alg regressed below pinned floor");
    }
    if let Some(pin_wrap) = rec.min_wrap_alg
        && st.min_wrap_alg() < pin_wrap
    {
        bail!("authority log min_wrap_alg regressed below pinned floor");
    }
    Ok(st)
}

fn reconstruct_state_for_recovery(
    pairs: Vec<(SignedLogEntry, Option<hogman_dag::CheckpointBlob>)>,
    expected_pk_recovery: &Ed25519PublicKey,
) -> anyhow::Result<AuthorityState> {
    if pairs.is_empty() {
        bail!("registry returned zero authority log entries");
    }
    let latest_cp_idx = pairs
        .iter()
        .enumerate()
        .skip(1)
        .rfind(|(_, (e, b))| matches!(e.body.op, LogOp::EmitCheckpoint(_)) && b.is_some())
        .map(|(i, _)| i);

    let state = if let Some(cp_idx) = latest_cp_idx {
        let mut full_spine = Vec::with_capacity(1 + cp_idx);
        full_spine.push(pairs[0].0.clone());
        full_spine.extend(
            pairs[1..cp_idx]
                .iter()
                .filter(|(e, _)| e.body.op.is_spine_op())
                .map(|(e, _)| e.clone()),
        );
        let (cp_entry, cp_blob_opt) = &pairs[cp_idx];
        let cp_blob = cp_blob_opt
            .as_ref()
            .expect("checkpoint blob checked present");
        let tail = &pairs[cp_idx + 1..];
        AuthorityState::from_spine_and_checkpoint_for_recovery(
            &full_spine,
            Some(cp_entry),
            Some(cp_blob),
            expected_pk_recovery,
            tail,
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
    } else {
        let spine = vec![pairs[0].0.clone()];
        let tail = &pairs[1..];
        AuthorityState::from_spine_and_checkpoint_for_recovery(
            &spine,
            None,
            None,
            expected_pk_recovery,
            tail,
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
    };

    Ok(state)
}

/// Plans a forward-only `RotateOwner` recovery transition for an already-enrolled `pen_slug`
/// strictly read-only: performs ZERO keygen, ZERO entry signing, ZERO registry writes, and
/// ZERO local store or keychain mutations (`D-106`, `D-134`).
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

/// Same as [`plan_recover_rotate_owner`], optionally enabling `clear_retired_handles`.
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

    let local_pre_sync_state = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten();
    let local_pre_sync_dir = rec.directory.clone();

    let (state, client_opt, pinned_relay_url, allowed_relay_urls) =
        if let Some(path) = authority_log_override {
            let st = load_authority_state_from_user_file_with_pin(
                path,
                &rec.genesis_hash,
                &rec.genesis_pk_owner,
                rec.min_owner_epoch,
            )
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
            rec.verify_authority_state(&st)?;
            (
                st,
                None,
                String::new(),
                rec.allowed_relay_urls
                    .iter()
                    .map(|u| u.as_str().to_owned())
                    .collect(),
            )
        } else if !offline {
            let client = RegistryClient::for_state_dir(
                store.root_dir(),
                rec.registry_url.clone(),
                allow_insecure_http,
            )?;
            let (stored_entries, meta) = client
                .fetch_entries_paginated(derived.sk_recovery(), &rec.group_id, 0)
                .await?;
            let pairs = fetch_entry_checkpoint_pairs(
                &client,
                derived.sk_recovery(),
                &rec.group_id,
                stored_entries,
            )
            .await?;
            let st = reconstruct_verified_state_for_enrolled_recovery(
                &rec,
                pairs,
                &derived.pk_recovery(),
            )?;
            (st, Some(client), meta.pinned_relay_url, meta.allowed_relay_urls)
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
            (
                st,
                None,
                String::new(),
                rec.allowed_relay_urls
                    .iter()
                    .map(|u| u.as_str().to_owned())
                    .collect(),
            )
        };

    if derived.pk_recovery() != state.pk_recovery() {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'; check word order and spelling (each pen has its own recovery phrase)",
            rec.pen_slug
        );
    }

    let hydrated =
        hydrate_recovery_context(&state, &derived, Some(&rec), client_opt.as_ref(), None).await?;
    let staged_resume = load_staged_recovery(store.root_dir(), &rec.group_id)?
        .filter(|s| s.target_owner_epoch == state.owner_epoch());

    build_plan_from_context(PlanBuildContext {
        state,
        registry_url: rec.registry_url.clone(),
        pen_slug: rec.pen_slug.clone(),
        pen_apex: rec.pen_apex.clone(),
        rec: Some(rec),
        local_pre_sync_state,
        local_pre_sync_dir,
        remote_host_shares: hydrated.remote_host_shares,
        pinned_relay_url,
        allowed_relay_urls,
        prev_dir: hydrated.prev_dir,
        degraded_pubkey_only: hydrated.degraded_pubkey_only,
        is_blank_machine: false,
        policy,
        clear_retired_handles,
        offline,
        allow_insecure_http,
        staged_resume,
    })
}

/// Plans blank-machine 24-word recovery without any prior local pen state (`D-134`):
///
/// 1. Enforces `dev_guard` (`reject_prod_url_in_dev_client`,
///    `reject_prod_registry_metadata_in_dev_client`) on `registry_url` and lookup relay URLs.
/// 2. Runs slug-blind `POST /v2/recovery/challenge` + authenticated `POST /v2/recovery/lookup`
///    signed by `sk_recovery` (ZERO `pen_slug` on the wire; uniform 404 on 0 or `>1` pens).
/// 3. Reconstructs full [`AuthorityState`] from `seq = 1` via
///    [`AuthorityState::from_spine_and_checkpoint_for_recovery`] anchored strictly on
///    `derived.pk_recovery()`.
/// 4. Verifies `decrypt_recovery_dk` succeeds locally and unwraps current `GMK` from either
///    uncompacted Layer-0 `recovery_wrap` or `lookup.recovery_wrap` (ALWAYS verified against
///    `state.key_commit()`, failing closed immediately on stale/tampered wraps).
/// 5. Verifies `prev_dir.pen_slug == expected_slug` whenever `expected_pen_slug` is provided
///    and the directory decrypted.
pub async fn plan_blank_machine_recovery(
    store: &ClientStore,
    registry_url: Url,
    phrase: &RecoveryPhrase,
    policy: RecoveryRevocationPolicy,
    expected_pen_slug: Option<&str>,
    allow_insecure_http: bool,
    clear_retired_handles: bool,
) -> anyhow::Result<RecoverRotateOwnerPlan> {
    crate::dev_guard::reject_prod_url_in_dev_client("registry", &registry_url)?;
    let client =
        RegistryClient::for_state_dir(store.root_dir(), registry_url.clone(), allow_insecure_http)?;

    let derived = phrase.derive_secrets();
    let challenge = client.request_recovery_challenge().await?;
    let Some(lookup) = client
        .lookup_recovery_pen(derived.sk_recovery(), &challenge.challenge_hex)
        .await?
    else {
        bail!(
            "no unique pen matched this 24-word recovery phrase on the registry (pen not found, recovery key mismatch, or recovery phrase reused across multiple pens)"
        );
    };

    crate::dev_guard::reject_prod_registry_metadata_in_dev_client(
        &lookup.pinned_relay_url,
        &lookup.allowed_relay_urls,
    )?;

    let (stored_entries, meta) = client
        .fetch_entries_paginated(derived.sk_recovery(), &lookup.group_id, 0)
        .await?;
    let pairs = fetch_entry_checkpoint_pairs(
        &client,
        derived.sk_recovery(),
        &lookup.group_id,
        stored_entries,
    )
    .await?;
    let state = reconstruct_state_for_recovery(pairs, &derived.pk_recovery())?;
    if state.group_id() != lookup.group_id {
        bail!(
            "verified authority log group_id {} does not match recovery lookup group_id {}",
            state.group_id().to_hex(),
            lookup.group_id.to_hex()
        );
    }
    if state.head_seq() != meta.head_seq
        || state.head_hash() != meta.head_hash
        || state.owner_epoch() != meta.owner_epoch
        || state.recovery_epoch() != meta.recovery_epoch
        || state.gmk_epoch() != meta.gmk_epoch
        || state.is_frozen() != meta.frozen
    {
        bail!(
            "registry /entries metadata disagrees with cryptographically verified authority log head"
        );
    }

    let staged_resume = load_staged_recovery(store.root_dir(), &state.group_id())?
        .filter(|s| s.target_owner_epoch == state.owner_epoch());
    if let Some(existing) = store.get_pen(&state.group_id())
        && staged_resume.is_none()
    {
        bail!(
            "pen '{}' ({}) is already enrolled in this local state directory; run enrolled recovery with --pen {}",
            existing.pen_slug,
            existing.group_id.to_hex(),
            existing.pen_slug
        );
    }

    let hydrated = hydrate_recovery_context(
        &state,
        &derived,
        None,
        Some(&client),
        lookup.recovery_wrap.as_ref(),
    )
    .await?;

    let pen_slug = if let Some(ref dir) = hydrated.prev_dir {
        validate_pen_slug(&dir.pen_slug)?;
        if let Some(expected) = expected_pen_slug
            && dir.pen_slug != expected
        {
            bail!(
                "expected pen slug '{expected}' does not match verified decrypted directory pen_slug '{}'",
                dir.pen_slug
            );
        }
        dir.pen_slug.clone()
    } else if let Some(expected) = expected_pen_slug {
        validate_pen_slug(expected)?;
        expected.to_owned()
    } else {
        format!("pen-{}", &state.group_id().to_hex()[..12])
    };

    build_plan_from_context(PlanBuildContext {
        state,
        rec: None,
        local_pre_sync_state: None,
        local_pre_sync_dir: None,
        remote_host_shares: hydrated.remote_host_shares,
        registry_url,
        pinned_relay_url: lookup.pinned_relay_url,
        allowed_relay_urls: lookup.allowed_relay_urls,
        pen_slug,
        pen_apex: crate::dev_guard::DEFAULT_PEN_APEX.to_owned(),
        prev_dir: hydrated.prev_dir,
        degraded_pubkey_only: hydrated.degraded_pubkey_only,
        is_blank_machine: true,
        policy,
        clear_retired_handles,
        offline: false,
        allow_insecure_http,
        staged_resume,
    })
}

// ---------------------------------------------------------------------------
// Execution + Crash-Resumable Multi-Step Continuation
// ---------------------------------------------------------------------------

/// Executes a previously previewed [`RecoverRotateOwnerPlan`] with default options
/// (no confirmed surviving hosts, no blank-machine enroll, plaintext owner custody).
pub async fn execute_recover_rotate_owner_core(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    execute_recover_rotate_owner_with_options_no_republish(
        store,
        hot,
        owner,
        phrase,
        plan,
        RecoveryExecuteOptions::default(),
    )
    .await
}

/// Core D-134 recovery executor returning both [`RecoverRotateOwnerOutcome`] and
/// [`RecoveryPostRepublishContext`] BEFORE calling [`clear_staged_recovery`], allowing desktop
/// callers (`hogman-host-ops`) to immediately republish local host shares before wiping staged
/// continuation state.
pub async fn execute_recover_rotate_owner_with_options_core(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    opts: RecoveryExecuteOptions,
) -> anyhow::Result<(RecoverRotateOwnerOutcome, RecoveryPostRepublishContext)> {
    if let Some(staged) = plan.staged_resume.clone() {
        return Box::pin(resume_staged_recovery_inner(
            store,
            hot,
            owner,
            phrase,
            staged,
            plan.state,
            opts.seal_password.as_deref().map(String::as_str),
            plan.offline,
            plan.allow_insecure_http,
        ))
        .await;
    }

    let phase1 = Box::pin(execute_rotate_owner_phase1_inner(
        store, hot, owner, phrase, plan, opts,
    ))
    .await?;
    Box::pin(finish_post_rotation_steps_core(
        store, hot, owner, phase1, false,
    ))
    .await
}

/// Executes a previously previewed [`RecoverRotateOwnerPlan`] with full D-134 options:
/// confirmed surviving hosts for immediate `CertGrant` re-issuance and share
/// preservation, optional blank-machine `AddDevice` enrollment, optional password-sealed
/// `HGO1` owner vault, and crash-resumable staged continuation state (mobile-clean, without
/// desktop local host-share republish; desktop callers use `hogman_host_ops`).
pub async fn execute_recover_rotate_owner_with_options_no_republish(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    opts: RecoveryExecuteOptions,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let (outcome, ctx) = Box::pin(execute_recover_rotate_owner_with_options_core(
        store, hot, owner, phrase, plan, opts,
    ))
    .await?;
    clear_staged_recovery(store.root_dir(), &ctx.group_id)?;
    Ok(outcome)
}

/// Test-only crash seam: commits `RotateOwner` (seq `N`), promotes replacement owner keys and
/// persists `PenClientRecord`, while intentionally leaving `<state_dir>/pending/<gid>-recover.json`
/// on disk and returning BEFORE `AddDevice` (`N+1`), `IssueCertGrant`, `PUT /directory`, and
/// local host shares republish (`D-134`).
#[cfg(test)]
pub async fn execute_recover_rotate_owner_phase1_only(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    opts: RecoveryExecuteOptions,
) -> anyhow::Result<(GroupId, u64, u64)> {
    let phase1 = Box::pin(execute_rotate_owner_phase1_inner(
        store, hot, owner, phrase, plan, opts,
    ))
    .await?;
    Ok((
        phase1.staged.group_id,
        phase1.staged.target_owner_epoch,
        phase1.rotate_seq,
    ))
}

/// Core staged-recovery resume returning [`RecoveryPostRepublishContext`] BEFORE calling
/// [`clear_staged_recovery`] so desktop callers (`hogman-host-ops`) can republish local host
/// shares first.
pub async fn resume_staged_recovery_core(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    group_id: GroupId,
    seal_password: Option<&str>,
    allow_insecure_http: bool,
) -> anyhow::Result<(RecoverRotateOwnerOutcome, RecoveryPostRepublishContext)> {
    let staged = load_staged_recovery(store.root_dir(), &group_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "no staged recovery continuation state found for pen {}",
            group_id.to_hex()
        )
    })?;
    let derived = phrase.derive_secrets();
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        staged.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (stored_entries, _meta) = client
        .fetch_entries_paginated(derived.sk_recovery(), &group_id, 0)
        .await?;
    let pairs =
        fetch_entry_checkpoint_pairs(&client, derived.sk_recovery(), &group_id, stored_entries)
            .await?;
    let state = reconstruct_state_for_recovery(pairs, &derived.pk_recovery())?;
    if state.group_id() != group_id {
        bail!("verified authority log group_id mismatch while resuming staged recovery");
    }
    Box::pin(resume_staged_recovery_inner(
        store,
        hot,
        owner,
        phrase,
        staged,
        state,
        seal_password,
        false,
        allow_insecure_http,
    ))
    .await
}

/// Explicitly resumes an interrupted staged recovery from `<state_dir>/pending/<group_id>-recover.json`
/// after `RotateOwner` (seq `N`) already landed on the registry (`D-134`).
pub async fn resume_staged_recovery_no_republish(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    group_id: GroupId,
    seal_password: Option<&str>,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let (outcome, ctx) = Box::pin(resume_staged_recovery_core(
        store,
        hot,
        owner,
        phrase,
        group_id,
        seal_password,
        allow_insecure_http,
    ))
    .await?;
    clear_staged_recovery(store.root_dir(), &ctx.group_id)?;
    Ok(outcome)
}

struct Phase1Completed {
    staged: StagedRecoveryState,
    state: AuthorityState,
    sk_owner_new: Ed25519SecretKey,
    owner_kem_new: HybridKemKeyPair,
    owner_ek_hash_new: [u8; 32],
    new_gmk: Gmk,
    rotate_seq: u64,
    prev_owner_epoch: u64,
    registry_synced: bool,
    owner_key_custody: String,
    offline: bool,
    allow_insecure_http: bool,
    revoked_device_summaries: Vec<RecoveryDeviceSummary>,
    kept_device_summaries: Vec<RecoveryDeviceSummary>,
    already_revoked_devices: Vec<Ed25519PublicKey>,
    local_device_survives: bool,
    retired_handles_count: usize,
    handles_exhausted_at_unix: Option<i64>,
}

async fn execute_rotate_owner_phase1_inner(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    opts: RecoveryExecuteOptions,
) -> anyhow::Result<Phase1Completed> {
    let RecoverRotateOwnerPlan {
        group_id: _,
        pen_slug: planned_pen_slug,
        is_blank_machine,
        degraded_pubkey_only,
        has_staged_resume: _,
        owner_inheritable_handle,
        owner_inheritable_member_id,
        previous_owner_epoch: prev_owner_epoch,
        new_owner_epoch,
        next_seq: new_seq,
        next_gmk_epoch,
        cancels_pending_delete: _,
        unfreezes_equivocation: _,
        revoked_devices,
        revoked_device_summaries,
        kept_devices: _,
        kept_device_summaries,
        surviving_hosts: _,
        already_revoked_devices,
        revoked_grants_count,
        stripped_directory_members: _,
        stripped_directory_shares: _,
        stripped_share_names: _,
        stripped_relay_overrides: _,
        stripped_relay_urls,
        local_device_already_revoked,
        local_device_survives,
        retired_handles_count,
        handles_exhausted_at_unix,
        clear_retired_handles,
        mut state,
        rec,
        local_pre_sync_state: _,
        local_pre_sync_dir: _,
        remote_host_shares: _,
        registry_url,
        pinned_relay_url,
        allowed_relay_urls,
        pen_apex: planned_pen_apex,
        prev_dir,
        revoked_set,
        surviving_devices,
        offline,
        allow_insecure_http,
        staged_resume: _,
    } = plan;

    let derived = phrase.derive_secrets();
    if derived.pk_recovery() != state.pk_recovery() {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'; check word order and spelling (each pen has its own recovery phrase)",
            planned_pen_slug
        );
    }

    // Validate confirmed_surviving_hosts strictly against surviving active hosts!
    for host_pk in &opts.confirmed_surviving_hosts {
        let Some(dev) = surviving_devices.get(host_pk) else {
            bail!(
                "confirmed surviving host {} is not a surviving active device in this recovery plan",
                host_pk.to_hex()
            );
        };
        if !dev.is_host {
            bail!(
                "confirmed surviving host {} is not an active host (is_host=false)",
                host_pk.to_hex()
            );
        }
    }

    // Validate blank_machine_enroll configuration and resolve pen_slug / pen_apex / owner handle.
    let (effective_pen_slug, effective_pen_apex, skip_retire_owner_handle) =
        if is_blank_machine {
            let enroll_cfg = opts.blank_machine_enroll.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "blank-machine recovery requires BlankMachineEnrollConfig to enroll this machine"
                )
            })?;
            let slug = if degraded_pubkey_only {
                match enroll_cfg.pen_slug_override.as_deref() {
                    Some(raw) => {
                        validate_pen_slug(raw)?;
                        raw.to_owned()
                    }
                    None => planned_pen_slug.clone(),
                }
            } else {
                if let Some(raw) = enroll_cfg.pen_slug_override.as_deref()
                    && raw != planned_pen_slug
                {
                    bail!(
                        "pen_slug_override '{raw}' does not match verified decrypted directory pen_slug '{planned_pen_slug}'"
                    );
                }
                planned_pen_slug.clone()
            };
            let apex = match enroll_cfg.pen_apex_override.as_deref() {
                Some(raw) => {
                    validate_pen_apex(raw)?;
                    crate::dev_guard::reject_prod_domain_in_dev_client("pen_apex", raw)?;
                    raw.to_owned()
                }
                None => planned_pen_apex.clone(),
            };
            let resolved = resolve_blank_machine_identity(
                enroll_cfg,
                prev_dir.as_ref(),
                &surviving_devices,
                owner_inheritable_handle.as_deref(),
                owner_inheritable_member_id,
                clear_retired_handles,
            )?;
            (slug, apex, resolved.reclaimed_owner_handle)
        } else {
            if opts.blank_machine_enroll.is_some() {
                bail!("blank_machine_enroll is only valid during blank-machine recovery");
            }
            (planned_pen_slug, planned_pen_apex, None)
        };

    let group_id = state.group_id();
    let client_opt = if !offline {
        Some(RegistryClient::for_state_dir(
            store.root_dir(),
            registry_url.clone(),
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
    let key_commit = compute_key_commit(&group_id, new_owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &group_id,
        new_owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let now_unix = unix_now_secs();
    let pen_slug_binding =
        sign_pen_slug_binding(&sk_owner_new, group_id, new_owner_epoch, &effective_pen_slug)?;
    let rotate_dir_snap = build_rotate_owner_inline_directory(
        prev_dir.as_ref(),
        &effective_pen_slug,
        &surviving_devices,
        pen_slug_binding.clone(),
        owner_ek_new,
        clear_retired_handles,
        skip_retire_owner_handle.as_deref(),
        now_unix,
    )?;

    let enc_dir = encrypt_directory(
        &new_gmk,
        &group_id,
        new_owner_epoch,
        next_gmk_epoch,
        new_seq,
        &derived.pk_recovery(),
        &rotate_dir_snap,
    )?;

    let ns1_rotate_sig = sign_acme_owner_rotate(
        derived.sk_recovery(),
        &group_id,
        new_owner_epoch,
        &pk_owner_new,
    );
    let freshness_attestation = sign_epoch_freshness_attestation(
        derived.sk_recovery(),
        group_id,
        new_owner_epoch,
        state.recovery_epoch(),
        prev_seq,
        prev_hash.0,
        now_unix,
    )?;

    let rotate_entry: SignedLogEntry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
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
            &group_id,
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

    // Pre-seal replacement pending & active HGO1 bundles OUTSIDE `.state.lock`.
    let pre_sealed_bundles = match opts.seal_password.as_deref() {
        Some(pw) => {
            crate::state::validate_new_owner_password(pw)?;
            let pending_sealed = crate::state::seal_pending_hgo1_bundle(
                group_id,
                new_owner_epoch,
                Some(&sk_owner_new),
                Some(&owner_kem_new),
                pw,
            )?;
            let active_sealed = crate::state::seal_active_hgo1_bundle(
                group_id,
                &sk_owner_new,
                Some(&owner_kem_new),
                pw,
            )?;
            Some((pending_sealed, active_sealed))
        }
        None => None,
    };

    let staged = StagedRecoveryState {
        group_id,
        target_owner_epoch: new_owner_epoch,
        rotate_seq: rotate_entry.body.seq,
        pen_slug: effective_pen_slug.clone(),
        pen_apex: effective_pen_apex.clone(),
        registry_url: registry_url.clone(),
        pinned_relay_url: pinned_relay_url.clone(),
        allowed_relay_urls: allowed_relay_urls.clone(),
        is_blank_machine,
        degraded_pubkey_only,
        pre_rotation_directory: prev_dir,
        confirmed_surviving_hosts: opts.confirmed_surviving_hosts,
        clear_retired_handles,
        blank_machine_enroll: opts.blank_machine_enroll,
        owner_inheritable_handle,
        owner_inheritable_member_id,
        seal_owner_vault: pre_sealed_bundles.is_some(),
        revoked_devices,
        revoked_grants_count,
        local_device_already_revoked,
        stripped_relay_urls,
    };

    // Stage pending owner keys + pending RotateOwner op + 0600 staged recovery continuation state
    // atomically under ONE exclusive `.state.lock` BEFORE network POST!
    {
        let _lock = acquire_state_lock_exclusive(store.root_dir())?;
        if let Some((ref pending_sealed, _)) = pre_sealed_bundles {
            owner.write_sealed_pending_owner_vault(group_id, pending_sealed)?;
            delete_pending_owner_secret_key(owner, group_id)?;
            delete_pending_owner_kem_keypair(owner, group_id)?;
        } else {
            owner.delete_sealed_pending_owner_vault(group_id)?;
            store_pending_owner_secret_key(owner, group_id, new_owner_epoch, &sk_owner_new)?;
            store_pending_owner_kem_keypair(owner, group_id, new_owner_epoch, &owner_kem_new)?;
        }
        ClientStore::write_pending_op_locked(store.root_dir(), &rotate_entry)?;
        write_staged_recovery_locked(store.root_dir(), &staged)?;
    }

    let mut registry_synced = false;
    if let Some(ref client) = client_opt {
        client
            .append_entry(
                derived.sk_recovery(),
                &group_id,
                &rotate_entry,
                None,
                &wraps,
            )
            .await?;
        store.clear_pending_op(&group_id, rotate_entry.body.seq)?;
        registry_synced = true;
    }

    // Immediately promote replacement owner keys + GMK and persist PenClientRecord + AuthorityState
    // while KEEPING `<state_dir>/pending/<gid>-recover.json` until post-rotation steps finish!
    let sealed_post_recovery = pre_sealed_bundles.is_some();
    let promote_keys = || -> crate::Result<()> {
        if let Some((_, ref active_sealed)) = pre_sealed_bundles {
            owner.write_sealed_active_owner_vault(group_id, active_sealed)?;
            owner.delete_sealed_pending_owner_vault(group_id)?;
            let _ = owner.wipe_legacy_plaintext_owner_files(group_id)?;
        } else {
            owner.delete_sealed_active_owner_vault(group_id)?;
            owner.delete_sealed_pending_owner_vault(group_id)?;
            owner.store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner_new.as_bytes(),
            )?;
            store_owner_kem_keypair(owner, group_id, &owner_kem_new)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
            delete_pending_owner_secret_key(owner, group_id)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
            delete_pending_owner_kem_keypair(owner, group_id)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
        }
        store_pen_gmk(hot, group_id, &new_gmk)
            .map_err(|e| crate::CliError::Config(e.to_string()))?;
        Ok(())
    };

    if rec.is_some() {
        let dir_for_store = rotate_dir_snap.clone();
        store.mutate_pen_with_locked_post_commit(
            &group_id,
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
                        revoked_at_seq: Some(
                            existing_revoked_seq.unwrap_or_else(|| state.head_seq()),
                        ),
                        webview_cache_purged: true,
                    };
                    updated_rec.is_host = false;
                }
                updated_rec.directory_seq = 0;
                updated_rec.directory = Some(dir_for_store);
                updated_rec.owner_signed_relay_urls.clear();
                updated_rec.pending_restored_member_ids.clear();
                updated_rec.reset_host_shares_for_new_epoch();
                updated_rec.reconcile_share_pins_with_state(&state);
                Ok(())
            },
            |_updated_rec, _root_dir| promote_keys(),
        )?;
    } else {
        // Blank machine: create fresh device transport key + hybrid KEM + PenClientRecord!
        let master_seed = load_or_init_master_seed(hot)?;
        let sk_device = derive_pen_transport_key(&master_seed, &group_id);
        let pk_device = sk_device.public_key();
        let dev_kem = match load_device_hybrid_kem_opt(hot, group_id)? {
            Some(existing) => existing,
            None => HybridKemKeyPair::generate()?,
        };
        let mut parsed_relays = parse_and_validate_relays(&allowed_relay_urls, allow_insecure_http)?;
        apply_pinned_relay_hint(&mut parsed_relays, &pinned_relay_url);

        let mut new_rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            effective_pen_slug.clone(),
            effective_pen_apex.clone(),
            pk_device,
            state.pk_owner(),
            state.pk_recovery(),
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            registry_url.clone(),
            parsed_relays,
            Some(rotate_dir_snap),
        );
        new_rec.genesis_pk_owner = state.genesis_pk_owner();
        new_rec.record_verified_authority_head(&state);
        new_rec.pen_slug_binding = Some(pen_slug_binding);
        new_rec.freshness_attestation = Some(post_freshness);
        new_rec.owner_vault_sealed = sealed_post_recovery;
        new_rec.directory_seq = 0;
        new_rec.is_host = staged
            .blank_machine_enroll
            .as_ref()
            .is_some_and(|e| !e.client_only);

        store.insert_pen_with_authority_log_and_post_commit(
            new_rec,
            &state,
            |_inserted_rec, _root_dir| {
                store_device_hybrid_kem(hot, group_id, &dev_kem)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                promote_keys()
            },
        )?;
    }

    let owner_key_custody = if sealed_post_recovery {
        crate::state::OwnerCustodyKind::PasswordSealed
            .as_str()
            .to_owned()
    } else {
        crate::state::OwnerCustodyKind::PlaintextFile
            .as_str()
            .to_owned()
    };

    Ok(Phase1Completed {
        staged,
        state,
        sk_owner_new,
        owner_kem_new,
        owner_ek_hash_new,
        new_gmk,
        rotate_seq: rotate_entry.body.seq,
        prev_owner_epoch,
        registry_synced,
        owner_key_custody,
        offline,
        allow_insecure_http,
        revoked_device_summaries,
        kept_device_summaries,
        already_revoked_devices,
        local_device_survives,
        retired_handles_count,
        handles_exhausted_at_unix,
    })
}

/// Loads (or promotes from pending slots/vault) the replacement `(sk_owner_new, owner_kem_new)`
/// matching `state.pk_owner()` and `state.owner_ek_hash()` during crash-resume.
fn load_or_promote_resumed_owner_keys(
    state_dir: &Path,
    owner: &dyn OwnerKeyVaultStore,
    state: &AuthorityState,
    seal_password: Option<&str>,
) -> anyhow::Result<(Ed25519SecretKey, HybridKemKeyPair, bool)> {
    let group_id = state.group_id();

    // 1. Check already-promoted plaintext active slots first.
    if let Some(sk) = load_owner_secret_key_opt(owner, group_id)?
        && sk.public_key() == state.pk_owner()
        && let Some(kem) = load_owner_kem_keypair_opt(owner, group_id)?
        && state.owner_ek_hash() == Some(&compute_owner_ek_hash(&kem.public_key()?)?)
    {
        return Ok((sk, kem, false));
    }

    // 2. Check already-promoted sealed active vault when seal_password is provided.
    if let Some(pw) = seal_password {
        let fs_vault = OwnerKeyVault::open(state_dir)?;
        if let Ok(Some(unlocked)) = fs_vault.unlock_active_vault(group_id, pw)
            && unlocked.sk_owner.public_key() == state.pk_owner()
            && let Some(kem) = unlocked.owner_kem
            && state.owner_ek_hash() == Some(&compute_owner_ek_hash(&kem.public_key()?)?)
        {
            return Ok((unlocked.sk_owner, kem, true));
        }
    }

    // 3. Check unpromoted plaintext pending slots (Crash Case A: killed before promoting!).
    if let Some((_ep, pending_sk)) = load_pending_owner_secret_key_opt(owner, group_id)?
        && pending_sk.public_key() == state.pk_owner()
        && let Some((_kem_ep, pending_kem)) = load_pending_owner_kem_keypair_opt(owner, group_id)?
        && state.owner_ek_hash() == Some(&compute_owner_ek_hash(&pending_kem.public_key()?)?)
    {
        owner.delete_sealed_active_owner_vault(group_id)?;
        owner.delete_sealed_pending_owner_vault(group_id)?;
        store_owner_secret_key(owner, group_id, &pending_sk)?;
        store_owner_kem_keypair(owner, group_id, &pending_kem)?;
        delete_pending_owner_secret_key(owner, group_id)?;
        delete_pending_owner_kem_keypair(owner, group_id)?;
        return Ok((pending_sk, pending_kem, false));
    }

    // 4. Check unpromoted sealed pending vault (Crash Case A with sealed vault).
    if let Some(pw) = seal_password {
        let fs_vault = OwnerKeyVault::open(state_dir)?;
        if let Ok(Some(unlocked)) = fs_vault.unlock_pending_vault(group_id, pw)
            && let Some(sk) = unlocked.pending_sk_owner
            && sk.public_key() == state.pk_owner()
            && let Some(kem) = unlocked.pending_owner_kem
            && state.owner_ek_hash() == Some(&compute_owner_ek_hash(&kem.public_key()?)?)
        {
            let active_sealed = crate::state::seal_active_hgo1_bundle(
                group_id,
                &sk,
                Some(&kem),
                pw,
            )?;
            owner.write_sealed_active_owner_vault(group_id, &active_sealed)?;
            owner.delete_sealed_pending_owner_vault(group_id)?;
            let _ = owner.wipe_legacy_plaintext_owner_files(group_id)?;
            return Ok((sk, kem, true));
        }
    }

    bail!(
        "cannot resume staged recovery for pen {}: replacement owner keys matching epoch {} were not found in active or pending slots",
        group_id.to_hex(),
        state.owner_epoch()
    )
}

#[allow(clippy::too_many_arguments)]
async fn resume_staged_recovery_inner(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    staged: StagedRecoveryState,
    state: AuthorityState,
    seal_password: Option<&str>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<(RecoverRotateOwnerOutcome, RecoveryPostRepublishContext)> {
    if state.owner_epoch() != staged.target_owner_epoch {
        bail!(
            "cannot resume staged recovery for pen '{}': staged target_owner_epoch {} != live authority owner_epoch {}",
            staged.pen_slug,
            staged.target_owner_epoch,
            state.owner_epoch()
        );
    }

    let derived = phrase.derive_secrets();
    if derived.pk_recovery() != state.pk_recovery() {
        bail!(
            "this 24-word recovery phrase does not match pen '{}'",
            staged.pen_slug
        );
    }

    let (sk_owner_new, owner_kem_new, sealed_post_recovery) =
        load_or_promote_resumed_owner_keys(store.root_dir(), owner, &state, seal_password)?;
    let owner_ek_hash_new = compute_owner_ek_hash(&owner_kem_new.public_key()?)?;

    // Unwrap active GMK for `state` directly from verified Layer-0 recovery_wrap!
    let new_gmk = match recover_current_gmk_strict(&state, &derived, None)? {
        RecoveredGmkOutcome::Unwrapped(g) => g,
        RecoveredGmkOutcome::UnavailablePreUpgradeCompacted => {
            bail!(
                "cannot resume staged recovery: Layer-0 recovery_wrap for epoch {} is missing",
                state.owner_epoch()
            );
        }
    };
    store_pen_gmk(hot, staged.group_id, &new_gmk)?;
    let _ = store.clear_pending_op(&staged.group_id, staged.rotate_seq);

    // Ensure local PenClientRecord exists and reflects `state` (handles Crash Case A on blank or enrolled).
    let now_unix = unix_now_secs();
    let pen_slug_binding = sign_pen_slug_binding(
        &sk_owner_new,
        staged.group_id,
        state.owner_epoch(),
        &staged.pen_slug,
    )?;
    let post_freshness =
        mint_freshness_attestation_for_state(derived.sk_recovery(), &state, now_unix)?;

    if store.get_pen(&staged.group_id).is_none() {
        let master_seed = load_or_init_master_seed(hot)?;
        let sk_device = derive_pen_transport_key(&master_seed, &staged.group_id);
        let pk_device = sk_device.public_key();
        let dev_kem = match load_device_hybrid_kem_opt(hot, staged.group_id)? {
            Some(existing) => existing,
            None => HybridKemKeyPair::generate()?,
        };
        let mut parsed_relays =
            parse_and_validate_relays(&staged.allowed_relay_urls, allow_insecure_http)?;
        apply_pinned_relay_hint(&mut parsed_relays, &staged.pinned_relay_url);

        let mut new_rec = PenClientRecord::new_active(
            staged.group_id,
            state.genesis_hash(),
            staged.pen_slug.clone(),
            staged.pen_apex.clone(),
            pk_device,
            state.pk_owner(),
            state.pk_recovery(),
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            staged.registry_url.clone(),
            parsed_relays,
            None,
        );
        new_rec.genesis_pk_owner = state.genesis_pk_owner();
        new_rec.record_verified_authority_head(&state);
        new_rec.pen_slug_binding = Some(pen_slug_binding);
        new_rec.freshness_attestation = Some(post_freshness);
        new_rec.owner_vault_sealed = sealed_post_recovery;
        new_rec.directory_seq = 0;
        new_rec.is_host = staged
            .blank_machine_enroll
            .as_ref()
            .is_some_and(|e| !e.client_only);

        store.insert_pen_with_authority_log_and_post_commit(
            new_rec,
            &state,
            |_inserted_rec, _root_dir| {
                store_device_hybrid_kem(hot, staged.group_id, &dev_kem)
                    .map_err(|e| crate::CliError::Config(e.to_string()))
            },
        )?;
    } else {
        let local_already_revoked = staged.local_device_already_revoked;
        store.mutate_pen_with_locked_post_commit(
            &staged.group_id,
            Some(&state),
            |updated_rec| {
                updated_rec.record_verified_authority_head(&state);
                updated_rec.owner_epoch = state.owner_epoch();
                updated_rec.min_owner_epoch =
                    updated_rec.min_owner_epoch.max(state.owner_epoch());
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
                    || staged.is_blank_machine
                {
                    updated_rec.status = PenLifecycleStatus::Active;
                    updated_rec.is_host = state.is_host_active(&updated_rec.device_pubkey)
                        || staged
                            .blank_machine_enroll
                            .as_ref()
                            .is_some_and(|e| !e.client_only);
                } else {
                    updated_rec.status = PenLifecycleStatus::Quarantined {
                        reason: if local_already_revoked {
                            "local device was permanently revoked prior to ownership recovery; re-enroll a fresh device under the new owner key".to_owned()
                        } else {
                            "local device was revoked during ownership recovery; re-enroll a fresh device under the new owner key".to_owned()
                        },
                        revoked_at_seq: Some(state.head_seq()),
                        webview_cache_purged: true,
                    };
                    updated_rec.is_host = false;
                }
                updated_rec.owner_signed_relay_urls.clear();
                updated_rec.pending_restored_member_ids.clear();
                Ok(())
            },
            |_, _| Ok(()),
        )?;
    }

    let owner_key_custody = if sealed_post_recovery {
        crate::state::OwnerCustodyKind::PasswordSealed
            .as_str()
            .to_owned()
    } else {
        crate::state::OwnerCustodyKind::PlaintextFile
            .as_str()
            .to_owned()
    };

    let local_pk = store.get_pen(&staged.group_id).map(|r| r.device_pubkey);
    let local_device_survives = local_pk.is_some_and(|pk| {
        state.active_devices().contains_key(&pk) || staged.blank_machine_enroll.is_some()
    });
    let retired_handles_count = staged
        .pre_rotation_directory
        .as_ref()
        .map_or(0, |d| d.retired_handles.len());
    let handles_exhausted_at_unix = staged
        .pre_rotation_directory
        .as_ref()
        .and_then(|d| d.handles_exhausted_at_unix);
    let already_revoked_devices: Vec<Ed25519PublicKey> =
        state.revoked_pubkeys().iter().copied().collect();
    let empty_shares = BTreeMap::new();
    let make_summary = |pk: Ed25519PublicKey| {
        build_device_summary(
            pk,
            &state,
            local_pk,
            None,
            None,
            None,
            staged.pre_rotation_directory.as_ref(),
            &empty_shares,
            &staged.pen_slug,
            staged.is_blank_machine,
            staged.degraded_pubkey_only,
        )
    };
    let revoked_device_summaries = staged
        .revoked_devices
        .iter()
        .copied()
        .map(make_summary)
        .collect();
    let kept_device_summaries = state
        .active_devices()
        .keys()
        .copied()
        .map(make_summary)
        .collect();

    let phase1 = Phase1Completed {
        prev_owner_epoch: state.owner_epoch().saturating_sub(1),
        rotate_seq: staged.rotate_seq,
        staged,
        state,
        sk_owner_new,
        owner_kem_new,
        owner_ek_hash_new,
        new_gmk,
        registry_synced: !offline,
        owner_key_custody,
        offline,
        allow_insecure_http,
        revoked_device_summaries,
        kept_device_summaries,
        already_revoked_devices,
        local_device_survives,
        retired_handles_count,
        handles_exhausted_at_unix,
    };

    Box::pin(finish_post_rotation_steps_core(
        store, hot, owner, phase1, true,
    ))
    .await
}

async fn finish_post_rotation_steps_core(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phase1: Phase1Completed,
    resumed_from_staged_recovery: bool,
) -> anyhow::Result<(RecoverRotateOwnerOutcome, RecoveryPostRepublishContext)> {
    let Phase1Completed {
        staged,
        mut state,
        sk_owner_new,
        owner_kem_new,
        owner_ek_hash_new,
        new_gmk,
        rotate_seq,
        prev_owner_epoch,
        mut registry_synced,
        owner_key_custody,
        offline,
        allow_insecure_http,
        revoked_device_summaries,
        mut kept_device_summaries,
        already_revoked_devices,
        mut local_device_survives,
        retired_handles_count,
        handles_exhausted_at_unix,
    } = phase1;

    let group_id = staged.group_id;
    let client_opt = if !offline {
        Some(RegistryClient::for_state_dir(
            store.root_dir(),
            staged.registry_url.clone(),
            allow_insecure_http,
        )?)
    } else {
        None
    };

    let now_unix = unix_now_secs();

    // Step 1: Blank-machine self-enrollment (`AddDevice` at seq `N+1`, idempotent on resume).
    let mut blank_machine_enrolled_device: Option<Ed25519PublicKey> = None;
    let mut blank_machine_add_device_seq: Option<u64> = None;
    let mut blank_machine_profile: Option<(Ed25519PublicKey, MemberProfile, Option<String>)> = None;

    if let Some(ref enroll_cfg) = staged.blank_machine_enroll {
        let master_seed = load_or_init_master_seed(hot)?;
        let sk_device = derive_pen_transport_key(&master_seed, &group_id);
        let pk_device = sk_device.public_key();
        let is_host = !enroll_cfg.client_only;

        let surviving_pre_add: BTreeMap<Ed25519PublicKey, DeviceRecord> = state
            .active_devices()
            .iter()
            .filter(|(pk, _)| **pk != pk_device)
            .map(|(pk, dev)| (*pk, dev.clone()))
            .collect();
        let resolved_identity = resolve_blank_machine_identity(
            enroll_cfg,
            staged.pre_rotation_directory.as_ref(),
            &surviving_pre_add,
            staged.owner_inheritable_handle.as_deref(),
            staged.owner_inheritable_member_id,
            staged.clear_retired_handles,
        )?;
        let handle = resolved_identity.handle;
        let device_name = resolved_identity.device_name;
        let member_id = resolved_identity.member_id;
        let reclaimed_handle = resolved_identity.reclaimed_owner_handle;

        if !state.active_devices().contains_key(&pk_device) {
            let dev_kem = match load_device_hybrid_kem_opt(hot, group_id)? {
                Some(existing) => existing,
                None => {
                    let fresh = HybridKemKeyPair::generate()?;
                    store_device_hybrid_kem(hot, group_id, &fresh)?;
                    fresh
                }
            };
            let dev_ek = dev_kem.public_key()?;
            let device_pop = sign_device_pop(&sk_device, &group_id, &dev_ek)?;
            let device_wrap = wrap_gmk(
                &new_gmk,
                &dev_ek,
                &group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &pk_device,
            )?;

            let add_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner_new.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(device_wrap.wrap_alg),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: pk_device,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: dev_ek,
                    device_pop,
                    is_host,
                    device_wrap,
                })),
            }
            .sign(&sk_owner_new)?;

            state.apply_entry(add_entry.clone(), None)?;
            store.persist_pending_op_if_pen_exists(&add_entry)?;
            if let Some(ref client) = client_opt {
                client
                    .append_entry(&sk_owner_new, &group_id, &add_entry, None, &[])
                    .await?;
                store.clear_pending_op(&group_id, add_entry.body.seq)?;
                registry_synced = true;
            }
            blank_machine_add_device_seq = Some(add_entry.body.seq);

            store.mutate_pen_with_locked_post_commit(
                &group_id,
                Some(&state),
                |updated_rec| {
                    updated_rec.record_verified_authority_head(&state);
                    updated_rec.status = PenLifecycleStatus::Active;
                    updated_rec.is_host = state.is_host_active(&pk_device);
                    Ok(())
                },
                |_, _| Ok(()),
            )?;
        } else {
            blank_machine_add_device_seq = find_device_admission_meta(&state, &pk_device).0;
        }

        blank_machine_enrolled_device = Some(pk_device);
        local_device_survives = true;
        blank_machine_profile = Some((
            pk_device,
            MemberProfile {
                handle,
                device_name,
                member_id,
            },
            reclaimed_handle,
        ));
    }

    // Step 2: Re-issue fresh 90-day `CertGrant`s for every host in `confirmed_surviving_hosts`
    // PLUS the newly enrolled blank machine if `is_host == true` (idempotent on resume!).
    let mut hosts_needing_grant: BTreeSet<Ed25519PublicKey> = staged
        .confirmed_surviving_hosts
        .iter()
        .copied()
        .filter(|pk| state.is_host_active(pk))
        .collect();
    if let Some(local_pk) = blank_machine_enrolled_device
        && state.is_host_active(&local_pk)
    {
        hosts_needing_grant.insert(local_pk);
    }

    let mut issued_grants_by_host: BTreeMap<Ed25519PublicKey, GrantId> = BTreeMap::new();
    let mut reissued_grants: Vec<ReissuedHostGrant> = Vec::new();

    for host_pk in hosts_needing_grant {
        // Idempotent resume check: reuse an already-issued current-epoch active grant if present.
        if let Some((&existing_gid, existing_grant)) = state
            .effective_active_grants()
            .find(|(_, g)| g.host_pubkey == host_pk && g.owner_epoch == state.owner_epoch())
        {
            issued_grants_by_host.insert(host_pk, existing_gid);
            reissued_grants.push(ReissuedHostGrant {
                host_pubkey: host_pk,
                grant_id: existing_gid,
                expires_at_unix: existing_grant.expires_at_unix,
                entry_seq: state.head_seq(),
            });
            continue;
        }

        let grant_id = GrantId::generate()?;
        let expires_at_unix = CERT_GRANT_NO_EXPIRY_UNIX;
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner_new,
            &group_id,
            state.owner_epoch(),
            &grant_id,
            &host_pk,
            expires_at_unix,
        );
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner_new.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner_new)?;

        state.apply_entry(grant_entry.clone(), None)?;
        store.persist_pending_op_if_pen_exists(&grant_entry)?;
        if let Some(ref client) = client_opt {
            client
                .append_entry(&sk_owner_new, &group_id, &grant_entry, None, &[])
                .await?;
            store.clear_pending_op(&group_id, grant_entry.body.seq)?;
            registry_synced = true;
        }

        store.mutate_pen_with_locked_post_commit(
            &group_id,
            Some(&state),
            |updated_rec| {
                updated_rec.record_verified_authority_head(&state);
                Ok(())
            },
            |_, _| Ok(()),
        )?;

        issued_grants_by_host.insert(host_pk, grant_id);
        reissued_grants.push(ReissuedHostGrant {
            host_pubkey: host_pk,
            grant_id,
            expires_at_unix,
            entry_seq: grant_entry.body.seq,
        });
    }

    // Step 3: Build and publish final `PUT /directory` (`dir_seq = 1`) preserving surviving
    // members + blank machine profile + preserved `retired_handles` + `prev_dir.shares` ONLY
    // for `confirmed_surviving_hosts` (with updated `grant_id`), always clearing `allowed_relay_urls`.
    let owner_ek_new = owner_kem_new.public_key()?;
    let pen_slug_binding = sign_pen_slug_binding(
        &sk_owner_new,
        group_id,
        state.owner_epoch(),
        &staged.pen_slug,
    )?;
    let final_dir = build_final_post_rotation_directory(
        &staged,
        &state,
        pen_slug_binding,
        owner_ek_new,
        blank_machine_profile.clone(),
        &issued_grants_by_host,
        now_unix,
    )?;

    let pub_out = Box::pin(publish_directory_with_state(
        store,
        hot,
        owner,
        &state,
        client_opt.as_ref(),
        &sk_owner_new,
        final_dir.snapshot.clone(),
        0,
    ))
    .await?;

    // Include newly enrolled blank machine in kept_device_summaries if not already listed.
    if let Some((local_pk, ref profile, _)) = blank_machine_profile
        && !kept_device_summaries
            .iter()
            .any(|d| d.device_pubkey == local_pk)
    {
        kept_device_summaries.push(RecoveryDeviceSummary {
            device_pubkey: local_pk,
            fingerprint: format_device_fingerprint(&local_pk),
            handle: Some(profile.handle.clone()),
            device_name: Some(profile.device_name.clone()),
            is_local_device: true,
            is_host: state.is_host_active(&local_pk),
            admitted_at_seq: blank_machine_add_device_seq,
            admitted_owner_epoch: Some(state.owner_epoch()),
            has_active_cert_grant: reissued_grants.iter().any(|g| g.host_pubkey == local_pk),
            had_active_shares: Vec::new(),
            risk_flags: Vec::new(),
            default_revoke: false,
            kick_command: format!("hogman kick {} --pen {}", local_pk.to_hex(), staged.pen_slug),
        });
    }

    // Step 4 context: determine whether the local device is an active confirmed host so
    // desktop callers (`hogman-host-ops`) can immediately republish local shares/streams before
    // clearing staged recovery state.
    let should_republish_local_host_shares = if !offline {
        let local_pk = store.get_pen(&group_id).map(|r| r.device_pubkey);
        local_pk.is_some_and(|pk| {
            state.is_host_active(&pk)
                && (staged.confirmed_surviving_hosts.contains(&pk)
                    || (blank_machine_enrolled_device == Some(pk)))
        })
    } else {
        false
    };

    let kept_devices: Vec<Ed25519PublicKey> = state.active_devices().keys().copied().collect();
    let stripped_relay_overrides = !staged.stripped_relay_urls.is_empty();
    let stripped_directory_shares = final_dir.stripped_share_names.len();

    let outcome = RecoverRotateOwnerOutcome {
        group_id,
        pen_slug: staged.pen_slug,
        previous_owner_epoch: prev_owner_epoch,
        new_owner_epoch: state.owner_epoch(),
        pk_owner_new: sk_owner_new.public_key(),
        owner_ek_hash_hex: hex::encode(owner_ek_hash_new),
        entry_seq: rotate_seq,
        final_head_seq: state.head_seq(),
        gmk_epoch: state.gmk_epoch(),
        directory_seq: pub_out.dir_seq,
        revoked_devices: staged.revoked_devices,
        revoked_device_summaries,
        kept_devices,
        kept_device_summaries,
        already_revoked_devices,
        revoked_grants_count: staged.revoked_grants_count,
        reissued_grants,
        preserved_share_names: final_dir.preserved_share_names,
        stripped_directory_members: final_dir.stripped_members,
        stripped_directory_shares,
        stripped_share_names: final_dir.stripped_share_names,
        stripped_relay_overrides,
        stripped_relay_urls: staged.stripped_relay_urls,
        local_device_already_revoked: staged.local_device_already_revoked,
        local_device_survives,
        blank_machine_enrolled_device,
        blank_machine_add_device_seq,
        local_host_shares_republished: false,
        resumed_from_staged_recovery,
        degraded_pubkey_only: staged.degraded_pubkey_only,
        retired_handles_cleared: if staged.clear_retired_handles {
            retired_handles_count
        } else {
            0
        },
        cleared_handles_exhausted: staged.clear_retired_handles
            && handles_exhausted_at_unix.is_some(),
        registry_synced,
        owner_key_custody,
    };

    let ctx = RecoveryPostRepublishContext {
        group_id,
        state,
        registry_url: staged.registry_url,
        allow_insecure_http,
        should_republish_local_host_shares,
    };

    Ok((outcome, ctx))
}

/// Plans and executes a full forward-only `RotateOwner` recovery transition for `pen_slug` using
/// the offline 24-word [`RecoveryPhrase`] (`D-106`, `D-134`).
#[allow(clippy::too_many_arguments)]
pub async fn recover_rotate_owner_core(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_slug: &str,
    phrase: &RecoveryPhrase,
    policy: RecoveryRevocationPolicy,
    authority_log_override: Option<&Path>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    Box::pin(async move {
        let plan = Box::pin(plan_recover_rotate_owner(
            store,
            pen_slug,
            phrase,
            policy,
            authority_log_override,
            offline,
            allow_insecure_http,
        ))
        .await?;
        Box::pin(execute_recover_rotate_owner_core(
            store, hot, owner, phrase, plan,
        ))
        .await
    })
    .await
}

// ---------------------------------------------------------------------------
// Freshness & Cutover Attestation Helpers
// ---------------------------------------------------------------------------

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
