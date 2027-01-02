//! Strictly local, read-only pen status snapshot builder (`#4664`, `#4665` §5).
//!
//! Security invariants:
//! - Strictly local & read-only: zero network calls, zero file creations, zero mutations.
//! - NEVER emits invite IDs, keys, secrets, tokens, vouchers, proxy credentials, or grant
//!   material.
//! - Sanitizes all display names via `sanitize_device_name_for_render` and `sanitize_cli_display`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use hogman_client_core::{format_unix_brief, sanitize_cli_display};
use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, GroupId, HostShareKind, LogOp,
    format_device_name_for_render, sanitize_device_name_for_render,
};

use crate::config::HogmanConfig;
use crate::ops::server::format_short_device_fingerprint;
use crate::state::{
    ClientStore, OwnerKeyVaultStore, PenClientRecord, PenLifecycleStatus, PendingNotice,
    canonical_share_scope_key, hot_key_backend_name, open_owner_vault_readonly,
};

/// Headless, read-only local status snapshot across joined pens (excluding desktop daemon/API
/// socket probing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalStatusSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_channel: Option<String>,
    pub default_pen: Option<String>,
    pub state_dir: String,
    pub hot_key_backend: String,
    pub pens: Vec<PenStatusSnapshot>,
}

/// Summary view of one joined pen in [`LocalStatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PenStatusSnapshot {
    pub pen_slug: String,
    pub pen_apex: String,
    pub group_id: String,
    pub this_peer_id: String,
    pub this_handle: Option<String>,
    pub this_member_id: Option<String>,
    pub this_is_host: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete_at_unix: Option<i64>,
    pub is_owner: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_key_custody: Option<String>,
    pub owner_handle: Option<String>,
    pub owner_peer_id: Option<String>,
    pub head_seq: u64,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub directory_etag: String,
    pub member_ids_active: bool,
    pub handles_exhausted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handles_exhausted_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_handles: Vec<RetiredHandleStatusSummary>,
    pub members_can_host: bool,
    pub members: Vec<MemberStatusSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<ShareStatusSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_service_count: Option<usize>,
    pub pending_notices: Vec<PendingNoticeStatusSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphaned_share_slugs: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub self_revokes_since_gmk_rotation: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub staged_recovery_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn format_directory_etag(owner_epoch: u64, gmk_epoch: u64, dir_seq: u64) -> String {
    format!("{owner_epoch}:{gmk_epoch}:{dir_seq}")
}

/// Safe read-only projection of a persisted [`PendingNotice`] (`#4665` §2):
/// exposes ONLY notice kind, sanitized display handle/device name, and short fingerprint
/// (`XXXX-XXXX`), NEVER full 64-hex keys or secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingNoticeStatusSummary {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overflow_count: Option<u64>,
}

/// Safe read-only projection of one share in [`PenStatusSnapshot`] (`#6101`):
/// strictly excludes `grant_id` and 64-hex `host_pubkey`, and emits `url: Some("https://<fqdn>/")`
/// only for Web/Folder shares (Stream shares excluded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShareStatusSummary {
    pub share_slug: String,
    pub fqdn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub display_name: String,
    pub kind: &'static str,
    pub host_device_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_handle: Option<String>,
    pub hosted_by_this_device: bool,
    pub grant_active: bool,
}

/// Retired handle entry exposed in [`PenStatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetiredHandleStatusSummary {
    pub handle: String,
    pub member_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_restore_expires_at_unix: Option<i64>,
}

/// Member-grouped device summary in [`PenStatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberStatusSummary {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    pub devices: Vec<DeviceStatusSummary>,
}

/// Individual active device view in [`MemberStatusSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceStatusSummary {
    pub device_name: String,
    pub fingerprint: String,
    pub peer_id: String,
    pub role: &'static str,
    pub is_host: bool,
    pub is_this_device: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_service_count: Option<usize>,
}

fn sanitize_render(raw: &str) -> String {
    sanitize_cli_display(&sanitize_device_name_for_render(raw))
}

fn sanitize_device_render(raw: &str, pk: &Ed25519PublicKey) -> String {
    sanitize_cli_display(&format_device_name_for_render(raw, pk))
}

/// Read-only check verifying whether this device holds the active owner key for `group_id`.
pub fn check_local_owner_readonly(
    state_dir: &Path,
    group_id: GroupId,
    active_pk_owner: &Ed25519PublicKey,
) -> Result<bool, String> {
    let vault = open_owner_vault_readonly(state_dir);
    let info = vault
        .inspect_owner_state(group_id)
        .map_err(|err| sanitize_cli_display(&err.to_string()))?;
    info.matches_active_owner(active_pk_owner)
}

/// Derives `(owner_handle, owner_peer_id)` strictly from local read-only verified
/// Layer-0 authority state and decrypted directory snapshot (never guesses after an unowned
/// `RotateOwner`).
pub fn resolve_pen_owner_info(
    auth_state: Option<&AuthorityState>,
    rec: &PenClientRecord,
    effective_pk_owner: &Ed25519PublicKey,
    is_owner: bool,
) -> (Option<String>, Option<String>) {
    let dir = rec.directory.as_ref();
    let owner_device_pk: Option<Ed25519PublicKey> = if is_owner {
        Some(rec.device_pubkey)
    } else if auth_state.is_some_and(|st| st.active_devices().contains_key(effective_pk_owner))
        || dir.is_some_and(|d| d.members.contains_key(effective_pk_owner))
    {
        Some(*effective_pk_owner)
    } else if let Some(st) = auth_state
        && st.owner_epoch() == 1
        && let Some(entry) = st.entry(1)
        && let LogOp::Genesis(ref g) = entry.body.op
        && st.active_devices().contains_key(&g.initial_device_pubkey)
    {
        Some(g.initial_device_pubkey)
    } else {
        None
    };

    let owner_handle = owner_device_pk.and_then(|pk| {
        dir.and_then(|d| d.members.get(&pk))
            .map(|p| sanitize_render(&p.handle))
    });
    let owner_peer_id = owner_device_pk.map(|pk| pk.to_hex());
    (owner_handle, owner_peer_id)
}

fn count_server_shares_local(rec: &PenClientRecord, host_pk: &Ed25519PublicKey) -> usize {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    if let Some(cached) = rec.cached_host_shares.get(host_pk) {
        for entry in cached {
            if matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder) {
                keys.insert(entry.slug.clone());
            }
        }
    }
    if let Some(ref dir) = rec.directory {
        for def in dir.shares.values() {
            if def.host_pubkey == *host_pk {
                keys.insert(def.share_slug.clone());
            }
        }
    }
    keys.len()
}

fn count_server_stream_services_local(
    auth_state: Option<&AuthorityState>,
    rec: &PenClientRecord,
    host_pk: &Ed25519PublicKey,
) -> usize {
    if let Some(st) = auth_state {
        return crate::ops::resolve_effective_connect_services(st, rec)
            .into_iter()
            .filter(|s| s.host_peer_id == *host_pk)
            .count();
    }
    rec.cached_host_shares.get(host_pk).map_or(0, |entries| {
        entries
            .iter()
            .filter(|e| e.kind == HostShareKind::Stream && e.validate().is_ok())
            .count()
    })
}

/// Collects strictly read-only Web/Folder [`ShareStatusSummary`] entries for one pen
/// (`resolve_effective_pen_shares` excluding `HostShareKind::Stream`, plus active non-orphaned
/// `DirectorySnapshot.shares` with `grant_active: false`), never exposing `grant_id` or 64-hex
/// `host_pubkey` (`#4665` §5, `#6101`).
pub fn collect_pen_shares_readonly(
    auth_state: Option<&AuthorityState>,
    rec: &PenClientRecord,
    now_unix: i64,
) -> Vec<ShareStatusSummary> {
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        return Vec::new();
    }
    if auth_state.is_some_and(|st| st.is_frozen() || st.is_pending_delete()) {
        return Vec::new();
    }

    let make_share = |share_slug: &str,
                      fqdn: &str,
                      display_name: &str,
                      kind: HostShareKind,
                      host_pk: &Ed25519PublicKey,
                      grant_active: bool|
     -> Option<ShareStatusSummary> {
        let safe_slug = sanitize_render(share_slug);
        let safe_fqdn = sanitize_render(fqdn);
        let kind_str = match kind {
            HostShareKind::Web => "web",
            HostShareKind::Folder => "folder",
            HostShareKind::Stream => return None,
        };
        let (host_device_name, host_handle) =
            match rec.directory.as_ref().and_then(|d| d.members.get(host_pk)) {
                Some(profile) => (
                    sanitize_device_render(&profile.device_name, host_pk),
                    Some(sanitize_render(&profile.handle)),
                ),
                None => (sanitize_device_render("device", host_pk), None),
            };
        Some(ShareStatusSummary {
            share_slug: safe_slug,
            url: Some(format!("https://{safe_fqdn}/")),
            fqdn: safe_fqdn,
            display_name: sanitize_render(display_name),
            kind: kind_str,
            host_device_name,
            host_handle,
            hosted_by_this_device: *host_pk == rec.device_pubkey,
            grant_active,
        })
    };

    let mut shares_by_slug: BTreeMap<String, ShareStatusSummary> = BTreeMap::new();
    if let Some(st) = auth_state {
        for route in crate::ops::resolve_effective_pen_shares(st, rec, now_unix) {
            if let Some(summary) = make_share(
                &route.share_slug,
                &route.fqdn,
                &route.display_name,
                route.kind,
                &route.host_pubkey,
                true,
            ) {
                shares_by_slug.insert(summary.share_slug.clone(), summary);
            }
        }
    }

    if let Some(ref dir) = rec.directory {
        let orphaned: BTreeSet<&str> = rec
            .orphaned_share_slugs
            .iter()
            .map(String::as_str)
            .collect();
        for (share_key, def) in &dir.shares {
            let scope_key = canonical_share_scope_key(&def.share_slug);
            if orphaned.contains(scope_key.as_str())
                || auth_state.is_some_and(|st| !st.is_host_active(&def.host_pubkey))
            {
                continue;
            }
            let Ok(label) = ShareLabel::new(&def.share_slug, &rec.pen_slug) else {
                continue;
            };
            if share_key.as_str() != label.as_label().as_str() {
                continue;
            }
            let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
                continue;
            };
            let safe_slug = sanitize_render(&def.share_slug);
            if shares_by_slug.contains_key(&safe_slug) {
                continue;
            }
            let kind = rec
                .cached_host_shares
                .get(&def.host_pubkey)
                .and_then(|entries| {
                    entries.iter().find(|e| {
                        e.slug == def.share_slug
                            && matches!(e.kind, HostShareKind::Web | HostShareKind::Folder)
                            && e.validate().is_ok()
                    })
                })
                .map(|e| e.kind)
                .unwrap_or(HostShareKind::Web);
            if let Some(summary) = make_share(
                &def.share_slug,
                &fqdn,
                &def.display_name,
                kind,
                &def.host_pubkey,
                false,
            ) {
                shares_by_slug.insert(summary.share_slug.clone(), summary);
            }
        }
    }

    shares_by_slug.into_values().collect()
}

/// Builds a strictly read-only [`PenStatusSnapshot`] for a single local pen record.
pub fn build_pen_status_snapshot(
    state_dir: &Path,
    store: &ClientStore,
    rec: &PenClientRecord,
) -> PenStatusSnapshot {
    let errors = Vec::new();
    let mut warnings = Vec::new();
    let auth_state = match store.load_pen_authority_log_readonly(&rec.group_id) {
        Ok(st) => st,
        Err(err) => {
            let log_path = store.authority_log_path(&rec.group_id);
            warnings.push(format!(
                "authority log '{}' failed to load ({}) — run `hogman doctor` or `hogman status --sync --pen {}`",
                sanitize_cli_display(&log_path.display().to_string()),
                sanitize_cli_display(&err.to_string()),
                sanitize_render(&rec.pen_slug)
            ));
            None
        }
    };

    let (status, delete_seq, delete_at_unix) = match &rec.status {
        PenLifecycleStatus::Active if rec.head_seq == 0 => {
            ("pending approval".to_owned(), None, None)
        }
        PenLifecycleStatus::Active => ("active".to_owned(), None, None),
        PenLifecycleStatus::Quarantined { .. } => ("quarantined".to_owned(), None, None),
        PenLifecycleStatus::Frozen { .. } => ("frozen".to_owned(), None, None),
        PenLifecycleStatus::PendingDelete {
            delete_seq,
            delete_at_unix,
            ..
        } => (
            "pending delete".to_owned(),
            Some(*delete_seq),
            *delete_at_unix,
        ),
    };

    let effective_pk_owner = auth_state.as_ref().map_or(rec.pk_owner, |st| st.pk_owner());
    let head_seq = auth_state.as_ref().map_or(rec.head_seq, |st| st.head_seq());
    let owner_epoch = auth_state
        .as_ref()
        .map_or(rec.owner_epoch, |st| st.owner_epoch());
    let gmk_epoch = auth_state
        .as_ref()
        .map_or(rec.gmk_epoch, |st| st.gmk_epoch());
    let owner_inspection = open_owner_vault_readonly(state_dir).inspect_owner_state(rec.group_id);
    let (is_owner, owner_key_custody, staged_recovery_keys) = match owner_inspection {
        Ok(ref info) => {
            if let Err(err) = info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed) {
                warnings.push(sanitize_cli_display(&err.to_string()));
            }
            if info.leftover_plaintext_with_sealed_vault {
                warnings.push(format!(
                    "leftover unencrypted plaintext owner key file(s) exist alongside sealed vault; run `hogman pen lock --pen {}` to wipe them",
                    sanitize_render(&rec.pen_slug)
                ));
            }
            let owner_ok = match info.matches_active_owner(&effective_pk_owner) {
                Ok(v) => v,
                Err(err) => {
                    if !warnings.iter().any(|w| w.contains(&err)) {
                        warnings.push(err);
                    }
                    false
                }
            };
            (owner_ok, Some(info.custody.as_str().to_owned()), info.format_staged_recovery_notes(owner_epoch, None))
        }
        Err(err) => {
            let msg = format!("owner vault could not be inspected ({})", sanitize_cli_display(&err.to_string()));
            warnings.push(msg.clone());
            (false, None, vec![msg])
        }
    };
    let (owner_handle, owner_peer_id) =
        resolve_pen_owner_info(auth_state.as_ref(), rec, &effective_pk_owner, is_owner);

    let mut grouped: BTreeMap<String, (Option<String>, Vec<DeviceStatusSummary>)> = BTreeMap::new();
    let mut push_device = |pk: &Ed25519PublicKey,
                           raw_handle: &str,
                           raw_dev_name: &str,
                           member_id_hex: Option<String>,
                           is_host: bool| {
        let handle = sanitize_render(raw_handle);
        let device_name = sanitize_device_render(raw_dev_name, pk);
        let share_count = is_host.then(|| count_server_shares_local(rec, pk));
        let stream_service_count =
            is_host.then(|| count_server_stream_services_local(auth_state.as_ref(), rec, pk));
        let entry = grouped.entry(handle).or_insert_with(|| (None, Vec::new()));
        if entry.0.is_none() {
            entry.0 = member_id_hex;
        }
        entry.1.push(DeviceStatusSummary {
            device_name,
            fingerprint: format_short_device_fingerprint(pk),
            peer_id: pk.to_hex(),
            role: if is_host { "SERVER" } else { "personal" },
            is_host,
            is_this_device: *pk == rec.device_pubkey,
            share_count,
            stream_service_count,
        });
    };

    if let Some(ref st) = auth_state {
        for (pk, dev_rec) in st.active_devices() {
            let is_host = dev_rec.is_host && st.is_host_active(pk);
            let profile_opt = rec.directory.as_ref().and_then(|d| d.members.get(pk));
            let (raw_handle, raw_dev_name) = profile_opt
                .map(|p| (p.handle.as_str(), p.device_name.as_str()))
                .unwrap_or(("(unknown)", "device"));
            let member_id_hex = profile_opt.and_then(|p| p.member_id).map(hex::encode);
            push_device(pk, raw_handle, raw_dev_name, member_id_hex, is_host);
        }
    } else if let Some(ref dir) = rec.directory {
        for (pk, profile) in &dir.members {
            let is_host = *pk == rec.device_pubkey && rec.is_host;
            push_device(
                pk,
                &profile.handle,
                &profile.device_name,
                profile.member_id.map(hex::encode),
                is_host,
            );
        }
    }

    let members: Vec<MemberStatusSummary> = grouped
        .into_iter()
        .map(|(handle, (member_id, mut devices))| {
            devices.sort_by(|a, b| a.device_name.cmp(&b.device_name).then_with(|| a.fingerprint.cmp(&b.fingerprint)));
            MemberStatusSummary { handle, member_id, devices }
        })
        .collect();

    let pending_notices: Vec<PendingNoticeStatusSummary> = rec
        .pending_notices
        .iter()
        .map(|notice| match notice {
            PendingNotice::NewMemberDevice { handle, device_name, device_pubkey_hex, fingerprint } => {
                let (safe_dn, short_fp) = match Ed25519PublicKey::from_hex(device_pubkey_hex) {
                    Ok(pk) => (sanitize_device_render(device_name, &pk), format_short_device_fingerprint(&pk)),
                    Err(_) => (sanitize_render(device_name), sanitize_cli_display(&fingerprint.chars().take(9).collect::<String>())),
                };
                PendingNoticeStatusSummary {
                    kind: "new_member_device",
                    handle: Some(sanitize_render(handle)),
                    device_name: Some(safe_dn),
                    short_fingerprint: Some(short_fp),
                    overflow_count: None,
                }
            }
            PendingNotice::NewMemberDeviceOverflow { count } => PendingNoticeStatusSummary {
                kind: "new_member_device_overflow",
                handle: None, device_name: None, short_fingerprint: None,
                overflow_count: Some(*count),
            },
            PendingNotice::HostingEnabled => PendingNoticeStatusSummary {
                kind: "hosting_enabled",
                handle: None, device_name: None, short_fingerprint: None, overflow_count: None,
            },
        })
        .collect();

    let self_revokes_since_gmk_rotation = if is_owner {
        auth_state.as_ref().map_or(0, crate::ops::count_self_revokes_since_last_gmk_rotation)
    } else {
        0
    };
    let orphaned_share_slugs: Vec<String> = rec.orphaned_share_slugs.iter().map(|s| sanitize_render(s)).collect();
    let dir_seq = rec.directory_seq;
    let directory_etag = format_directory_etag(owner_epoch, gmk_epoch, dir_seq);
    let stream_service_count = auth_state.as_ref().map(|st| crate::ops::resolve_effective_connect_services(st, rec).len());
    let now_unix = crate::ops::unix_now_secs();
    let shares = collect_pen_shares_readonly(auth_state.as_ref(), rec, now_unix);
    let safe_slug = sanitize_render(&rec.pen_slug);
    let dir_ref = rec.directory.as_ref();
    let member_ids_active = dir_ref.is_some_and(hogman_dag::DirectorySnapshot::is_phase_b_identity_active);
    let handles_exhausted = dir_ref.is_some_and(hogman_dag::DirectorySnapshot::handles_exhausted);
    let handles_exhausted_at_unix = dir_ref.and_then(|d| d.handles_exhausted_at_unix);
    let members_can_host = dir_ref.is_none_or(|d| d.members_can_host);
    let retired_handles: Vec<RetiredHandleStatusSummary> = dir_ref
        .map(|d| {
            d.retired_handles
                .iter()
                .map(|(h, mid)| RetiredHandleStatusSummary {
                    handle: sanitize_render(h),
                    member_id: hex::encode(mid),
                    pending_restore_expires_at_unix: is_owner
                        .then(|| {
                            rec.pending_restored_member_ids
                                .get(h)
                                .filter(|p| p.is_active_at(now_unix) && p.member_id == *mid)
                                .map(|p| p.expires_at_unix)
                        })
                        .flatten(),
                })
                .collect()
        })
        .unwrap_or_default();

    if handles_exhausted {
        let latch_desc = handles_exhausted_at_unix
            .map(|ts| format!(" (latched {})", format_unix_brief(ts)))
            .unwrap_or_default();
        warnings.push(format!(
            "retired handles reached the 512-entry limit{latch_desc}; new member handles and renames are paused — run `hogman pen recover --pen {safe_slug} --clear-retired-handles` after auditing app accounts"
        ));
    }

    if matches!(rec.status, PenLifecycleStatus::Active)
        && let Some(ref st) = auth_state
    {
        for conflict in crate::ops::detect_share_slug_conflicts(st, rec, now_unix) {
            let safe_share = sanitize_render(&conflict.share_slug);
            let competing: Vec<String> = conflict
                .competing_hosts
                .iter()
                .map(|pk| match rec.directory.as_ref().and_then(|d| d.members.get(pk)) {
                    Some(p) => format!(
                        "@{}/{} [{}]",
                        sanitize_render(&p.handle),
                        sanitize_device_render(&p.device_name, pk),
                        format_short_device_fingerprint(pk)
                    ),
                    None => format!("[{}]", format_short_device_fingerprint(pk)),
                })
                .collect();
            if conflict.pinned_host.is_none() && !conflict.orphaned {
                warnings.push(format!(
                    "Share slug collision on '{safe_share}': advertised by multiple hosts ({}) — routing paused until owner runs `hogman share assign {safe_share} --device <host> --pen {safe_slug}`",
                    competing.join(", ")
                ));
            } else if let Some(pinned_pk) = conflict.pinned_host {
                warnings.push(format!(
                    "Share '{safe_share}' pinned to [{}] is also advertised by {} (ignored; owner can reassign via `hogman share assign {safe_share} --device <host> --pen {safe_slug}`)",
                    format_short_device_fingerprint(&pinned_pk),
                    competing.join(", ")
                ));
            }
        }
    }

    let this_profile = rec
        .directory
        .as_ref()
        .and_then(|d| d.members.get(&rec.device_pubkey));
    let this_handle = this_profile.map(|p| sanitize_render(&p.handle));
    let this_member_id = this_profile.and_then(|p| p.member_id).map(hex::encode);
    let this_is_host = matches!(rec.status, PenLifecycleStatus::Active)
        && auth_state.as_ref().map_or(rec.is_host, |st| {
            !st.is_frozen() && !st.is_pending_delete() && st.is_host_active(&rec.device_pubkey)
        });

    PenStatusSnapshot {
        pen_slug: safe_slug,
        pen_apex: sanitize_render(&rec.pen_apex),
        group_id: rec.group_id.to_hex(),
        this_peer_id: rec.device_pubkey.to_hex(),
        this_handle,
        this_member_id,
        this_is_host,
        status,
        delete_seq,
        delete_at_unix,
        is_owner,
        owner_key_custody,
        owner_handle,
        owner_peer_id,
        head_seq,
        owner_epoch,
        gmk_epoch,
        dir_seq,
        directory_etag,
        member_ids_active,
        handles_exhausted,
        handles_exhausted_at_unix,
        retired_handles,
        members_can_host,
        members,
        shares,
        stream_service_count,
        pending_notices,
        orphaned_share_slugs,
        self_revokes_since_gmk_rotation,
        staged_recovery_keys,
        errors,
        warnings,
    }
}

/// Builds a strictly read-only [`LocalStatusSnapshot`] from local state + config (zero network
/// calls, zero file writes, zero desktop daemon socket probing).
pub fn build_local_status_snapshot(
    state_dir: &Path,
    config: &HogmanConfig,
    pen_filter: Option<&str>,
) -> anyhow::Result<LocalStatusSnapshot> {
    let store = ClientStore::open_readonly(state_dir.to_path_buf())?;

    let mut active_slugs: Vec<String> = store
        .list_pens()
        .into_iter()
        .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
        .map(|r| r.pen_slug.clone())
        .collect();
    active_slugs.sort();

    let default_pen = if active_slugs.len() == 1 {
        Some(sanitize_render(&active_slugs[0]))
    } else if let Some(ref configured) = config.default_pen {
        store
            .find_by_slug(configured)
            .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
            .map(|r| sanitize_render(&r.pen_slug))
    } else {
        None
    };

    let mut records: Vec<&PenClientRecord> = match pen_filter {
        Some(slug) => {
            let rec = store
                .find_by_slug(slug)
                .ok_or_else(|| anyhow::anyhow!("pen '{slug}' not found in local state"))?;
            vec![rec]
        }
        None => store.list_pens(),
    };
    records.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let pens = records
        .into_iter()
        .map(|rec| build_pen_status_snapshot(state_dir, &store, rec))
        .collect();

    let client_channel = if crate::dev_guard::IS_DEV_CLIENT {
        Some("dev-client".to_owned())
    } else {
        None
    };

    Ok(LocalStatusSnapshot {
        client_channel,
        default_pen,
        state_dir: sanitize_cli_display(&state_dir.display().to_string()),
        hot_key_backend: hot_key_backend_name().to_owned(),
        pens,
    })
}
