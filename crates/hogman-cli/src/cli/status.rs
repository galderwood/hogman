//! Strictly local, read-only `hogman status [--pen <slug>] [--json]` (`#4664`, `#4665` §5).
//!
//! Security invariants:
//! - Strictly local & read-only: zero network calls, zero file creations, zero mutations.
//! - NEVER prints invite IDs, keys, secrets, tokens, vouchers, proxy credentials, or grant
//!   material in either human output or `--json`.
//! - Sanitizes all display names via `sanitize_device_name_for_render` and `sanitize_cli_display`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, HostShareKind, LogOp, format_device_name_for_render,
    sanitize_device_name_for_render,
};

use crate::config::HogmanConfig;
use crate::state::{
    ClientStore, OwnerKeyVaultStore, PenClientRecord, PenLifecycleStatus, PendingNotice,
    open_hot_keychain, open_owner_vault_readonly,
};

use super::CliContext;
use super::terminal::sanitize_cli_display;

/// Machine-readable JSON output for `hogman status --json` (strictly free of keys, secrets,
/// invite IDs, tokens, or grant material per `#4665` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_channel: Option<String>,
    pub default_pen: Option<String>,
    pub state_dir: String,
    pub hot_key_backend: String,
    pub daemon_socket_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_socket_error: Option<String>,
    pub api_socket_ready: bool,
    pub dial_socket_ready: bool,
    pub pens: Vec<PenStatusView>,
}

/// Summary view of one joined pen in [`StatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PenStatusView {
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
    pub retired_handles: Vec<RetiredHandleStatusView>,
    pub members_can_host: bool,
    pub members: Vec<MemberStatusView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<ShareStatusView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_service_count: Option<usize>,
    pub pending_notices: Vec<PendingNoticeStatusView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphaned_share_slugs: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub self_revokes_since_gmk_rotation: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub staged_recovery_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_grant_status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Safe read-only projection of a persisted [`PendingNotice`] for `hogman status` (`#4665` §2):
/// exposes ONLY notice kind, sanitized display handle/device name, and short fingerprint
/// (`XXXX-XXXX`), NEVER full 64-hex keys or secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingNoticeStatusView {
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

/// Safe read-only projection of one share in [`PenStatusView`] (`#6101`):
/// strictly excludes `grant_id` and 64-hex `host_pubkey`, and emits `url: Some("https://<fqdn>/")`
/// only for Web/Folder shares (`None` for Game shares; Stream shares excluded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShareStatusView {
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

/// Retired handle entry exposed in [`PenStatusView`] (`hogman status --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetiredHandleStatusView {
    pub handle: String,
    pub member_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_restore_expires_at_unix: Option<i64>,
}

/// Member-grouped device summary in [`PenStatusView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberStatusView {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    pub devices: Vec<DeviceStatusView>,
}

/// Individual active device view in [`MemberStatusView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceStatusView {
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

fn short_device_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

pub(crate) fn check_local_owner_readonly(
    state_dir: &Path,
    group_id: hogman_dag::GroupId,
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
pub(crate) fn resolve_pen_owner_info(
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
            if !matches!(
                entry.kind,
                hogman_dag::HostShareKind::Web | hogman_dag::HostShareKind::Folder
            ) {
                continue;
            }
            keys.insert(entry.slug.clone());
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
    rec.cached_host_shares
        .get(host_pk)
        .map_or(0, |entries| {
            entries
                .iter()
                .filter(|e| {
                    matches!(
                        e.kind,
                        hogman_dag::HostShareKind::Stream | hogman_dag::HostShareKind::Game
                    ) && e.validate().is_ok()
                })
                .count()
        })
}

/// Collects strictly read-only Web/Folder/Game [`ShareStatusView`] entries for one pen
/// (`resolve_effective_pen_shares` excluding `HostShareKind::Stream`, plus active non-orphaned
/// `DirectorySnapshot.shares` with `grant_active: false`), never exposing `grant_id` or 64-hex
/// `host_pubkey` (`#4665` §5, `#6101`).
pub(crate) fn collect_pen_shares_readonly(
    auth_state: Option<&AuthorityState>,
    rec: &PenClientRecord,
    now_unix: i64,
) -> Vec<ShareStatusView> {
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        return Vec::new();
    }
    if auth_state.is_some_and(|st| st.is_frozen() || st.is_pending_delete()) {
        return Vec::new();
    }

    let lookup_host_identity = |host_pk: &Ed25519PublicKey| -> (String, Option<String>) {
        match rec.directory.as_ref().and_then(|d| d.members.get(host_pk)) {
            Some(profile) => (
                sanitize_device_render(&profile.device_name, host_pk),
                Some(sanitize_render(&profile.handle)),
            ),
            None => (sanitize_device_render("device", host_pk), None),
        }
    };

    let mut shares_by_slug: BTreeMap<String, ShareStatusView> = BTreeMap::new();

    if let Some(st) = auth_state {
        for route in crate::ops::resolve_effective_pen_shares(st, rec, now_unix) {
            if route.kind == HostShareKind::Stream {
                continue;
            }
            let safe_slug = sanitize_render(&route.share_slug);
            let safe_fqdn = sanitize_render(&route.fqdn);
            let safe_display = sanitize_render(&route.display_name);
            let (kind_str, url) = match route.kind {
                HostShareKind::Web => ("web", Some(format!("https://{safe_fqdn}/"))),
                HostShareKind::Folder => ("folder", Some(format!("https://{safe_fqdn}/"))),
                HostShareKind::Game => ("game", None),
                HostShareKind::Stream => continue,
            };
            let (host_device_name, host_handle) = lookup_host_identity(&route.host_pubkey);
            shares_by_slug.insert(
                safe_slug.clone(),
                ShareStatusView {
                    share_slug: safe_slug,
                    fqdn: safe_fqdn,
                    url,
                    display_name: safe_display,
                    kind: kind_str,
                    host_device_name,
                    host_handle,
                    hosted_by_this_device: route.host_pubkey == rec.device_pubkey,
                    grant_active: true,
                },
            );
        }
    }

    if let Some(ref dir) = rec.directory {
        let orphaned: BTreeSet<&str> = rec
            .orphaned_share_slugs
            .iter()
            .map(String::as_str)
            .collect();
        for (share_key, def) in &dir.shares {
            let scope_key = crate::state::canonical_share_scope_key(&def.share_slug);
            if orphaned.contains(scope_key.as_str()) {
                continue;
            }
            if auth_state.is_some_and(|st| !st.is_host_active(&def.host_pubkey)) {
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
            let matching_host_entry = rec
                .cached_host_shares
                .get(&def.host_pubkey)
                .and_then(|entries| {
                    entries.iter().find(|e| {
                        e.slug == def.share_slug
                            && matches!(e.kind, HostShareKind::Web | HostShareKind::Folder)
                            && e.validate().is_ok()
                    })
                });
            let kind = matching_host_entry
                .map(|e| e.kind)
                .unwrap_or(HostShareKind::Web);
            let safe_fqdn = sanitize_render(&fqdn);
            let (kind_str, url) = match kind {
                HostShareKind::Web => ("web", Some(format!("https://{safe_fqdn}/"))),
                HostShareKind::Folder => ("folder", Some(format!("https://{safe_fqdn}/"))),
                HostShareKind::Game => ("game", None),
                HostShareKind::Stream => continue,
            };
            let (host_device_name, host_handle) = lookup_host_identity(&def.host_pubkey);
            shares_by_slug.insert(
                safe_slug.clone(),
                ShareStatusView {
                    share_slug: safe_slug,
                    fqdn: safe_fqdn,
                    url,
                    display_name: sanitize_render(&def.display_name),
                    kind: kind_str,
                    host_device_name,
                    host_handle,
                    hosted_by_this_device: def.host_pubkey == rec.device_pubkey,
                    grant_active: false,
                },
            );
        }
    }

    shares_by_slug.into_values().collect()
}

fn build_pen_status_view(
    state_dir: &Path,
    store: &ClientStore,
    rec: &PenClientRecord,
) -> PenStatusView {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let auth_state = match store.load_pen_authority_log_readonly(&rec.group_id) {
        Ok(st) => st,
        Err(err) => {
            let log_path = store.authority_log_path(&rec.group_id);
            warnings.push(format!(
                "authority log '{}' failed to load ({}) — run `hogman doctor` or `hogman sync --pen {}`",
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
            if let Err(err) = info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)
            {
                warnings.push(sanitize_cli_display(&err.to_string()));
            }
            if info.leftover_plaintext_with_sealed_vault {
                warnings.push(format!(
                    "leftover unencrypted plaintext owner key file(s) exist alongside sealed vault; run `hogman key lock --pen {}` to wipe them",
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
            (
                owner_ok,
                Some(info.custody.as_str().to_owned()),
                info.format_staged_recovery_notes(owner_epoch, None),
            )
        }
        Err(err) => {
            let safe = sanitize_cli_display(&err.to_string());
            warnings.push(format!("owner vault could not be inspected ({safe})"));
            (
                false,
                None,
                vec![format!("owner vault could not be inspected ({safe})")],
            )
        }
    };
    let (owner_handle, owner_peer_id) =
        resolve_pen_owner_info(auth_state.as_ref(), rec, &effective_pk_owner, is_owner);

    let mut grouped: BTreeMap<String, (Option<String>, Vec<DeviceStatusView>)> = BTreeMap::new();
    if let Some(ref st) = auth_state {
        for (pk, dev_rec) in st.active_devices() {
            let is_host = dev_rec.is_host && st.is_host_active(pk);
            let profile_opt = rec.directory.as_ref().and_then(|d| d.members.get(pk));
            let (raw_handle, raw_dev_name) = profile_opt
                .map(|p| (p.handle.as_str(), p.device_name.as_str()))
                .unwrap_or(("(unknown)", "device"));
            let member_id_hex = profile_opt.and_then(|p| p.member_id).map(hex::encode);
            let handle = sanitize_render(raw_handle);
            let device_name = sanitize_device_render(raw_dev_name, pk);
            let share_count = if is_host {
                Some(count_server_shares_local(rec, pk))
            } else {
                None
            };
            let stream_service_count = if is_host {
                Some(count_server_stream_services_local(Some(st), rec, pk))
            } else {
                None
            };
            let entry = grouped.entry(handle).or_insert_with(|| (None, Vec::new()));
            if entry.0.is_none() {
                entry.0 = member_id_hex;
            }
            entry.1.push(DeviceStatusView {
                device_name,
                fingerprint: short_device_fingerprint(pk),
                peer_id: pk.to_hex(),
                role: if is_host { "SERVER" } else { "personal" },
                is_host,
                is_this_device: *pk == rec.device_pubkey,
                share_count,
                stream_service_count,
            });
        }
    } else if let Some(ref dir) = rec.directory {
        for (pk, profile) in &dir.members {
            let is_host = *pk == rec.device_pubkey && rec.is_host;
            let handle = sanitize_render(&profile.handle);
            let device_name = sanitize_device_render(&profile.device_name, pk);
            let member_id_hex = profile.member_id.map(hex::encode);
            let share_count = if is_host {
                Some(count_server_shares_local(rec, pk))
            } else {
                None
            };
            let stream_service_count = if is_host {
                Some(count_server_stream_services_local(None, rec, pk))
            } else {
                None
            };
            let entry = grouped.entry(handle).or_insert_with(|| (None, Vec::new()));
            if entry.0.is_none() {
                entry.0 = member_id_hex;
            }
            entry.1.push(DeviceStatusView {
                device_name,
                fingerprint: short_device_fingerprint(pk),
                peer_id: pk.to_hex(),
                role: if is_host { "SERVER" } else { "personal" },
                is_host,
                is_this_device: *pk == rec.device_pubkey,
                share_count,
                stream_service_count,
            });
        }
    }

    let mut members: Vec<MemberStatusView> = Vec::with_capacity(grouped.len());
    for (handle, (member_id, mut devices)) in grouped {
        devices.sort_by(|a, b| {
            a.device_name
                .cmp(&b.device_name)
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        members.push(MemberStatusView {
            handle,
            member_id,
            devices,
        });
    }

    let pending_notices: Vec<PendingNoticeStatusView> = rec
        .pending_notices
        .iter()
        .map(|notice| match notice {
            PendingNotice::NewMemberDevice {
                handle,
                device_name,
                device_pubkey_hex,
                fingerprint,
            } => {
                let (safe_dn, short_fp) = match Ed25519PublicKey::from_hex(device_pubkey_hex) {
                    Ok(pk) => (
                        sanitize_device_render(device_name, &pk),
                        short_device_fingerprint(&pk),
                    ),
                    Err(_) => {
                        let short: String = fingerprint.chars().take(9).collect();
                        (sanitize_render(device_name), sanitize_cli_display(&short))
                    }
                };
                PendingNoticeStatusView {
                    kind: "new_member_device",
                    handle: Some(sanitize_render(handle)),
                    device_name: Some(safe_dn),
                    short_fingerprint: Some(short_fp),
                    overflow_count: None,
                }
            }
            PendingNotice::NewMemberDeviceOverflow { count } => PendingNoticeStatusView {
                kind: "new_member_device_overflow",
                handle: None,
                device_name: None,
                short_fingerprint: None,
                overflow_count: Some(*count),
            },
            PendingNotice::HostingEnabled => PendingNoticeStatusView {
                kind: "hosting_enabled",
                handle: None,
                device_name: None,
                short_fingerprint: None,
                overflow_count: None,
            },
        })
        .collect();

    let self_revokes_since_gmk_rotation = if is_owner {
        auth_state
            .as_ref()
            .map_or(0, crate::ops::count_self_revokes_since_last_gmk_rotation)
    } else {
        0
    };

    let orphaned_share_slugs: Vec<String> = rec
        .orphaned_share_slugs
        .iter()
        .map(|s| sanitize_render(s))
        .collect();

    let dir_seq = rec.directory_seq;
    let directory_etag = crate::daemon::format_directory_etag(owner_epoch, gmk_epoch, dir_seq);
    let stream_service_count = auth_state
        .as_ref()
        .map(|st| crate::ops::resolve_effective_connect_services(st, rec).len());

    let now_unix = crate::ops::unix_now_secs();
    let shares = collect_pen_shares_readonly(auth_state.as_ref(), rec, now_unix);

    let safe_slug = sanitize_render(&rec.pen_slug);
    let dir_ref = rec.directory.as_ref();
    let member_ids_active =
        dir_ref.is_some_and(hogman_dag::DirectorySnapshot::is_phase_b_identity_active);
    let handles_exhausted = dir_ref.is_some_and(hogman_dag::DirectorySnapshot::handles_exhausted);
    let handles_exhausted_at_unix = dir_ref.and_then(|d| d.handles_exhausted_at_unix);
    let members_can_host = dir_ref.is_none_or(|d| d.members_can_host);
    let retired_handles: Vec<RetiredHandleStatusView> = dir_ref
        .map(|d| {
            d.retired_handles
                .iter()
                .map(|(h, mid)| {
                    let pending_restore_expires_at_unix = if is_owner {
                        rec.pending_restored_member_ids
                            .get(h)
                            .filter(|p| p.is_active_at(now_unix) && p.member_id == *mid)
                            .map(|p| p.expires_at_unix)
                    } else {
                        None
                    };
                    RetiredHandleStatusView {
                        handle: sanitize_render(h),
                        member_id: hex::encode(mid),
                        pending_restore_expires_at_unix,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    if handles_exhausted {
        let latch_desc = handles_exhausted_at_unix
            .map(|ts| format!(" (latched {})", super::style::format_unix_brief(ts)))
            .unwrap_or_default();
        warnings.push(format!(
            "retired handles reached the 512-entry limit{latch_desc}; new member handles and renames are paused — run `hogman recover --pen {safe_slug} --clear-retired-handles` after auditing app accounts"
        ));
    }

    let is_sealed_active_owner = is_owner
        && owner_key_custody.as_deref()
            == Some(crate::state::OwnerCustodyKind::PasswordSealed.as_str());
    let mut cert_grant_fail = false;
    let mut cert_grant_warn = false;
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
                        short_device_fingerprint(pk)
                    ),
                    None => format!("[{}]", short_device_fingerprint(pk)),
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
                    short_device_fingerprint(&pinned_pk),
                    competing.join(", ")
                ));
            }
        }
        for exp in crate::daemon::collect_expiring_cert_grants(st, rec, Some(state_dir), now_unix) {
            let host_fp = crate::ops::format_device_fingerprint(&exp.host_pubkey);
            let scope = sanitize_cli_display(&exp.scope_label);
            let status_desc = if exp.remaining_secs <= 0 {
                "expired".to_owned()
            } else {
                let days = (exp.remaining_secs + 86_399) / 86_400;
                format!("expires in <= {days}d")
            };
            if is_sealed_active_owner
                && exp.remaining_secs < crate::daemon::EXPIRING_GRANT_SEALED_FAIL_THRESHOLD_SECS
            {
                cert_grant_fail = true;
                errors.push(format!(
                    "CertGrant urgent renewal required (< 7d on password-sealed owner vault): host {host_fp} ({scope}) {status_desc} — run `hogman grant renew --pen {safe_slug}`"
                ));
            } else {
                cert_grant_warn = true;
                let action = if is_sealed_active_owner {
                    format!(
                        "owner vault is password-sealed (unattended renewal disabled); run `hogman grant renew --pen {safe_slug}`"
                    )
                } else {
                    format!(
                        "ensure `hogman daemon` is running on the owner device or run `hogman grant renew --pen {safe_slug}`"
                    )
                };
                warnings.push(format!(
                    "CertGrant renewal needed (<= 14d): host {host_fp} ({scope}) {status_desc} — {action}"
                ));
            }
        }
    }
    let cert_grant_status = if cert_grant_fail {
        Some("fail".to_owned())
    } else if cert_grant_warn {
        Some("warn".to_owned())
    } else {
        None
    };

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

    PenStatusView {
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
        cert_grant_status,
        errors,
        warnings,
    }
}

/// Builds a strictly read-only [`StatusReport`] from local state + config (zero network calls,
/// zero file writes).
pub fn build_status_report(
    state_dir: &Path,
    config: &HogmanConfig,
    socket_path: &Path,
    pen_filter: Option<&str>,
) -> anyhow::Result<StatusReport> {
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
        .map(|rec| build_pen_status_view(state_dir, &store, rec))
        .collect();

    let (daemon_socket_ready, raw_socket_error) =
        crate::native_host::check_daemon_socket_status(socket_path);
    let daemon_socket_error = raw_socket_error.map(|e| sanitize_cli_display(&e));
    #[cfg(unix)]
    let (api_socket_ready, dial_socket_ready) = (
        crate::native_host::check_daemon_socket_status(&crate::daemon::default_api_socket_path(
            state_dir,
        ))
        .0,
        crate::native_host::check_daemon_socket_status(
            &crate::daemon::default_api_dial_socket_path(state_dir),
        )
        .0,
    );
    #[cfg(not(unix))]
    let (api_socket_ready, dial_socket_ready) = (false, false);
    #[cfg(feature = "dev-client")]
    let client_channel = Some("dev-client".to_owned());
    #[cfg(not(feature = "dev-client"))]
    let client_channel = None;

    Ok(StatusReport {
        client_channel,
        default_pen,
        state_dir: sanitize_cli_display(&state_dir.display().to_string()),
        hot_key_backend: crate::state::hot_key_backend_name().to_owned(),
        daemon_socket_ready,
        daemon_socket_error,
        api_socket_ready,
        dial_socket_ready,
        pens,
    })
}

/// Renders [`StatusReport`] for human terminal output.
pub fn render_status_plain(report: &StatusReport) -> String {
    render_status_with_color(report, false)
}

pub(crate) fn render_status_with_color(report: &StatusReport, use_color: bool) -> String {
    let mut out = String::new();
    let default_label = report.default_pen.as_deref().unwrap_or("(none)");
    let daemon_label = if report.daemon_socket_ready {
        super::style::ok("running", use_color)
    } else if let Some(ref err) = report.daemon_socket_error {
        super::style::error(
            &format!("socket error ({err}) — run `hogman doctor`"),
            use_color,
        )
    } else {
        super::style::warn("not running", use_color)
    };
    #[cfg(feature = "dev-client")]
    out.push_str(&format!(
        "Client:      {}\n",
        super::style::warn("hogman-dev (dev-client, non-prod)", use_color)
    ));
    out.push_str(&format!(
        "Default pen: {}\n",
        super::style::pen_name(default_label, use_color)
    ));
    out.push_str(&format!("State dir:   {}\n", report.state_dir));
    out.push_str(&format!("Hot keys:    {}\n", report.hot_key_backend));
    out.push_str(&format!("Daemon:      {daemon_label}\n"));

    if report.pens.is_empty() {
        out.push_str("\nNo pens configured locally. Run `hogman init` or `hogman knock`.\n");
        return out;
    }

    for pen in &report.pens {
        let owner_badge = if pen.is_owner {
            if pen.owner_key_custody.as_deref()
                == Some(crate::state::OwnerCustodyKind::PasswordSealed.as_str())
            {
                " [Owner · locked]"
            } else {
                " [Owner]"
            }
        } else {
            ""
        };
        out.push_str(&format!(
            "\nPen: {} ({}) — {}{owner_badge}\n",
            super::style::pen_name(&pen.pen_slug, use_color),
            pen.pen_apex,
            super::style::heading(&pen.status, use_color)
        ));
        let meta = format!(
            "  seq={}, owner_epoch={}, gmk_epoch={}",
            pen.head_seq, pen.owner_epoch, pen.gmk_epoch
        );
        out.push_str(&format!("{}\n", super::style::dim(&meta, use_color)));
        if let Some(ref owner_handle) = pen.owner_handle
            && !owner_handle.is_empty()
        {
            out.push_str(&format!(
                "  Owner: @{}\n",
                sanitize_cli_display(owner_handle)
            ));
        }
        if !pen.members_can_host {
            out.push_str("  Policy: members_can_host=off (new non-owner joins default to client-only)\n");
        }
        for rh in &pen.retired_handles {
            if let Some(exp) = rh.pending_restore_expires_at_unix {
                let prefix = format!("  {} ", super::style::warn("! Pending restore:", use_color));
                let body = format!(
                    "@{} (member_id {}, expires {}) — approve with `hogman approve --pen {}` or cancel with `hogman member restore {} --cancel --pen {}`",
                    rh.handle,
                    rh.member_id,
                    super::style::format_unix_brief(exp),
                    pen.pen_slug,
                    rh.handle,
                    pen.pen_slug,
                );
                out.push_str(&format!(
                    "{}\n",
                    super::style::wrap_indented(&body, super::style::WRAP_WIDTH, &prefix, "    ")
                ));
            }
        }
        if let Some(delete_seq) = pen.delete_seq {
            let when = match pen.delete_at_unix {
                Some(ts) => format!(", scheduled purge {}", super::style::format_unix_brief(ts)),
                None => String::new(),
            };
            let prefix = format!(
                "  {} ",
                super::style::warn("! Pending deletion:", use_color)
            );
            let body = format!(
                "delete_seq={delete_seq}{when} (72-hour freeze window) — cancel with `hogman pen cancel-delete {}`",
                pen.pen_slug
            );
            out.push_str(&format!(
                "{}\n",
                super::style::wrap_indented(&body, super::style::WRAP_WIDTH, &prefix, "    ")
            ));
        }
        if !pen.errors.is_empty() {
            for err in &pen.errors {
                let prefix = format!("  {} ", super::style::error("! Error:", use_color));
                out.push_str(&format!(
                    "{}\n",
                    super::style::wrap_indented(err, super::style::WRAP_WIDTH, &prefix, "    ")
                ));
            }
        }
        if !pen.warnings.is_empty() {
            for warn in &pen.warnings {
                let prefix = format!("  {} ", super::style::error("! Warning:", use_color));
                out.push_str(&format!(
                    "{}\n",
                    super::style::wrap_indented(warn, super::style::WRAP_WIDTH, &prefix, "    ")
                ));
            }
        }
        if !pen.orphaned_share_slugs.is_empty() {
            let prefix = format!("  {} ", super::style::warn("! Orphaned shares:", use_color));
            let slugs = pen.orphaned_share_slugs.join(", ");
            let body = format!(
                "{slugs} (pinned host inactive; blocked from takeover until Owner reassigns):"
            );
            out.push_str(&format!(
                "{}\n",
                super::style::wrap_indented(&body, super::style::WRAP_WIDTH, &prefix, "    ")
            ));
            for slug in &pen.orphaned_share_slugs {
                out.push_str(&format!(
                    "    hogman share assign {slug} --device <host> --pen {}\n",
                    pen.pen_slug
                ));
            }
        }

        if !pen.staged_recovery_keys.is_empty() {
            for note in &pen.staged_recovery_keys {
                let prefix = format!(
                    "  {} ",
                    super::style::warn("! Staged recovery key:", use_color)
                );
                let body = format!("{note} — run `hogman sync`");
                out.push_str(&format!(
                    "{}\n",
                    super::style::wrap_indented(&body, super::style::WRAP_WIDTH, &prefix, "    ")
                ));
            }
        }

        out.push('\n');
        if pen.members.is_empty() {
            out.push_str("  Members: (none synced yet)\n");
        } else {
            out.push_str("  Members:\n");
            let name_width = pen
                .members
                .iter()
                .flat_map(|m| m.devices.iter())
                .map(|d| d.device_name.chars().count())
                .max()
                .unwrap_or(0)
                .clamp(1, 32);
            let share_col_width = pen
                .members
                .iter()
                .flat_map(|m| m.devices.iter())
                .filter_map(|d| d.share_count)
                .map(|n| {
                    if n == 1 {
                        "1 share".len()
                    } else {
                        format!("{n} shares").len()
                    }
                })
                .max()
                .unwrap_or(0);
            for member in &pen.members {
                out.push_str(&format!("    {}\n", member.handle));
                for dev in &member.devices {
                    let name_pad = name_width.saturating_sub(dev.device_name.chars().count());
                    let role_padded = format!("{:<8}", dev.role);
                    let shares_text =
                        match (dev.share_count, dev.stream_service_count.filter(|&m| m > 0)) {
                        (Some(1), Some(1)) => "1 share, 1 stream".to_owned(),
                        (Some(1), Some(m)) => format!("1 share, {m} streams"),
                        (Some(n), Some(1)) => format!("{n} shares, 1 stream"),
                        (Some(n), Some(m)) => format!("{n} shares, {m} streams"),
                        (Some(1), None) => "1 share".to_owned(),
                        (Some(n), None) => format!("{n} shares"),
                        (None, Some(1)) => "1 stream".to_owned(),
                        (None, Some(m)) => format!("{m} streams"),
                        (None, None) => String::new(),
                    };
                    let mut row = format!(
                        "      {}{}  [{}]  {role_padded}",
                        dev.device_name,
                        " ".repeat(name_pad),
                        dev.fingerprint,
                    );
                    if share_col_width > 0 {
                        if !shares_text.is_empty() {
                            row.push_str("  ");
                            row.push_str(&shares_text);
                            if dev.is_this_device {
                                let pad = share_col_width.saturating_sub(shares_text.len());
                                row.push_str(&" ".repeat(pad));
                            }
                        } else if dev.is_this_device {
                            row.push_str(&" ".repeat(share_col_width + 2));
                        }
                    }
                    if dev.is_this_device {
                        row.push_str("  ");
                        row.push_str(&super::style::pen_name("← this device", use_color));
                    }
                    out.push_str(row.trim_end());
                    out.push('\n');
                }
            }
        }

        if !pen.shares.is_empty() {
            out.push_str("\n  Shares:\n");
            let slug_width = pen
                .shares
                .iter()
                .map(|s| s.share_slug.chars().count())
                .max()
                .unwrap_or(0)
                .clamp(1, 20);
            for share in &pen.shares {
                let slug_pad = slug_width.saturating_sub(share.share_slug.chars().count());
                let target = match share.url.as_deref() {
                    Some(u) => super::style::url(u, use_color),
                    None => format!(
                        "hogman connect --pen {} {}",
                        pen.pen_slug, share.share_slug
                    ),
                };
                let mut meta_parts = Vec::new();
                meta_parts.push(share.kind.to_owned());
                let host_desc = match share.host_handle.as_deref() {
                    Some(h) if !h.is_empty() => format!("@{h}/{}", share.host_device_name),
                    _ => share.host_device_name.clone(),
                };
                meta_parts.push(host_desc);
                if share.hosted_by_this_device {
                    meta_parts.push("this device".to_owned());
                }
                if !share.grant_active {
                    meta_parts.push("cert grant pending".to_owned());
                }
                out.push_str(&format!(
                    "    {}{}  {}  ({})\n",
                    share.share_slug,
                    " ".repeat(slug_pad),
                    target,
                    meta_parts.join(", "),
                ));
            }
        }

        if !pen.pending_notices.is_empty() {
            out.push_str("\n  Pending notices:\n");
            let prefix = format!("    {} ", super::style::warn("! Notice:", use_color));
            for notice in &pen.pending_notices {
                let body = match notice.kind {
                    "new_member_device" => {
                        let dn = notice.device_name.as_deref().unwrap_or("device");
                        let fp = notice.short_fingerprint.as_deref().unwrap_or("????-????");
                        let handle = notice.handle.as_deref().unwrap_or("your account");
                        format!(
                            "new device \"{dn}\" [{fp}] was added to your account '{handle}'. If you did not request this, contact your pen owner."
                        )
                    }
                    "new_member_device_overflow" => {
                        let count = notice.overflow_count.unwrap_or(0);
                        format!(
                            "{count} additional new device(s) were added to your account (notice queue cap reached). If you did not request this, contact your pen owner."
                        )
                    }
                    "hosting_enabled" => {
                        "hosting enabled for this device; run 'hogman share' to start.".to_owned()
                    }
                    other => other.to_owned(),
                };
                out.push_str(&format!(
                    "{}\n",
                    super::style::wrap_indented(&body, super::style::WRAP_WIDTH, &prefix, "      ")
                ));
            }
        }

        if pen.self_revokes_since_gmk_rotation > 0 {
            let prefix = format!("  {} ", super::style::warn("! Notice:", use_color));
            let body = format!(
                "{} device(s) left via self-revocation since the last GMK rotation (gmk_epoch={}). Live access is revoked; metadata key clears at the next kick of a remaining device, or immediately via `hogman recover --pen {} --keep-device <pubkey>...` (requires your 24-word recovery phrase and replaces the owner key).",
                pen.self_revokes_since_gmk_rotation, pen.gmk_epoch, pen.pen_slug
            );
            out.push('\n');
            out.push_str(&format!(
                "{}\n",
                super::style::wrap_indented(&body, super::style::WRAP_WIDTH, &prefix, "    ")
            ));
        }
    }
    out
}

pub(super) fn run_status(
    ctx: &CliContext,
    default_sock: &Path,
    pen: Option<String>,
) -> anyhow::Result<()> {
    if ctx.state_dir.join("pobox_doors.json").is_file() {
        match (
            ClientStore::open(ctx.state_dir.clone()),
            open_hot_keychain(&ctx.state_dir),
        ) {
            (Ok(store), Ok(keychain)) => {
                if let Err(err) = crate::ops::pobox_door::sweep_expired_doors(&store, &keychain) {
                    tracing::warn!(%err, "failed sweeping expired PO Box doors during status");
                }
            }
            (Err(err), _) => {
                tracing::warn!(%err, "failed opening ClientStore to sweep expired PO Box doors during status");
            }
            (_, Err(err)) => {
                tracing::warn!(%err, "failed opening hot keychain to sweep expired PO Box doors during status");
            }
        }
    }
    let report = build_status_report(&ctx.state_dir, &ctx.config, default_sock, pen.as_deref())?;
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            render_status_with_color(&report, super::style::stdout_color(ctx.json))
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GroupId, HybridKemKeyPair, LogOp,
        MemberProfile, PROTOCOL_VERSION, ShareDefinition, SigAlg, SignupAdmissionVoucher,
        UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop,
        sign_genesis_freshness_attestation, wrap_gmk,
    };
    use url::Url;

    use crate::state::{
        HotKeySlot, HotKeychainStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore,
        open_hot_keychain, open_owner_vault,
    };

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let mut rnd = [0u8; 8];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .expect("rng");
            Self(std::env::temp_dir().join(format!("hm-status-{label}-{}", hex::encode(rnd))))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn status_is_strictly_readonly_on_nonexistent_and_populated_state_dir() {
        let work = TempDirGuard::new("readonly");
        let missing_dir = work.path().join("never-created");
        let sock = missing_dir.join("daemon.sock");

        let report =
            build_status_report(&missing_dir, &HogmanConfig::default(), &sock, None).unwrap();
        assert!(report.pens.is_empty());
        assert_eq!(report.default_pen, None);
        assert!(!report.daemon_socket_ready);
        assert!(!report.api_socket_ready);
        assert!(!report.dial_socket_ready);
        assert!(
            !missing_dir.exists(),
            "hogman status MUST NOT create missing state_dir"
        );

        // Create a populated minimal state_dir WITHOUT .state.lock, keys/, logs/, pending/, invites/.
        let min_dir = work.path().join("minimal");
        std::fs::create_dir_all(&min_dir).unwrap();
        let before_entries: BTreeSet<_> = std::fs::read_dir(&min_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let report2 = build_status_report(
            &min_dir,
            &HogmanConfig::default(),
            &min_dir.join("d.sock"),
            None,
        )
        .unwrap();
        assert!(report2.pens.is_empty());
        let after_entries: BTreeSet<_> = std::fs::read_dir(&min_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            before_entries, after_entries,
            "hogman status MUST NOT create lockfiles or subdirectories"
        );
    }

    #[test]
    fn status_renders_members_devices_and_excludes_all_secrets() {
        let work = TempDirGuard::new("secrets");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let hot = open_hot_keychain(&state_dir).unwrap();
        let owner = open_owner_vault(&state_dir).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev = Ed25519SecretKey::generate().unwrap();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let server_dev = Ed25519SecretKey::generate().unwrap();
        let server_kem = HybridKemKeyPair::generate().unwrap();
        let server_ek = server_kem.public_key().unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        owner
            .store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner.as_bytes(),
            )
            .unwrap();
        hot
            .store_hot_secret(
                &HotKeySlot::PenGmk(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                gmk.as_bytes(),
            )
            .unwrap();

        let grant_id = GrantId::from_bytes([0x77; 16]);

        let mut dir = DirectorySnapshot {
            pen_name: "Home Pen".to_owned(),
            pen_slug: "homepen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            owner_dev.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "macbook-pro".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            server_dev.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "nas-box".to_owned(),
                member_id: None,
            },
        );
        dir.shares.insert(
            "photos--homepen".to_owned(),
            ShareDefinition {
                share_slug: "photos".to_owned(),
                host_pubkey: server_dev.public_key(),
                display_name: "Photos".to_owned(),
                grant_id: Some(grant_id),
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev, &gid, &owner_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(&gmk, &owner_ek, &gid, 1, 1, &owner_dev.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_srv = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: server_dev.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: server_ek.clone(),
                device_pop: sign_device_pop(&server_dev, &gid, &server_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(&gmk, &server_ek, &gid, 1, 1, &server_dev.public_key())
                    .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_srv, None).unwrap();

        // Inject hostile ANSI + BiDi sequences into the cached local directory to prove
        // `hogman status` sanitizes untrusted display names defensively at render time!
        let mut cached_dir = dir;
        cached_dir
            .members
            .get_mut(&owner_dev.public_key())
            .unwrap()
            .device_name = "mac\x1b[31mbook\u{202E}pro".to_owned();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "homepen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            Some(cached_dir),
        );
        rec.record_verified_authority_head(&state);
        rec.directory_seq = 1;
        rec.admission_voucher = Some(SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: gid.to_hex(),
            pen_slug: "homepen".to_owned(),
            tier: "free".to_owned(),
            issued_at: now,
            expires_at: now + 3600,
            nonce: "VOUCHER_SECRET_NONCE_999".to_owned(),
            signature_hex: "VOUCHER_SECRET_SIG_888".to_owned(),
        });
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        // Add a second pen in pending-approval (head_seq == 0) and a third in Quarantined state.
        let pending_gid = GroupId::from_bytes([0x22; 32]);
        let pending_rec = PenClientRecord::new_active(
            pending_gid,
            EntryHash::from_bytes([0x23; 32]),
            "pendingpen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            0,
            0,
            EntryHash::ZERO,
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            None,
        );
        store.upsert_pen(pending_rec).unwrap();

        let q_gid = GroupId::from_bytes([0x33; 32]);
        let mut q_rec = PenClientRecord::new_active(
            q_gid,
            EntryHash::from_bytes([0x34; 32]),
            "kickedpen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            9,
            EntryHash::from_bytes([0x35; 32]),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            None,
        );
        q_rec.status = PenLifecycleStatus::Quarantined {
            revoked_at_seq: Some(9),
            reason: "revoked_secret_detail".to_owned(),
            webview_cache_purged: true,
        };
        store.upsert_pen(q_rec).unwrap();

        let cfg = HogmanConfig {
            default_pen: Some("homepen".to_owned()),
            proxy: Some("https://proxyuser:TOPSECRET_PROXY_PASS@proxy.example:8443".to_owned()),
            ..Default::default()
        };

        let report =
            build_status_report(&state_dir, &cfg, &state_dir.join("daemon.sock"), None).unwrap();
        assert_eq!(report.default_pen.as_deref(), Some("homepen"));
        assert_eq!(report.pens.len(), 3);

        let home = report
            .pens
            .iter()
            .find(|p| p.pen_slug == "homepen")
            .unwrap();
        assert_eq!(home.status, "active");
        assert_eq!(home.group_id, gid.to_hex());
        assert_eq!(home.this_peer_id, owner_dev.public_key().to_hex());
        assert!(home.is_owner);
        assert_eq!(home.head_seq, 2);
        assert_eq!(home.owner_epoch, 1);
        assert_eq!(home.gmk_epoch, 1);
        assert_eq!(home.dir_seq, 1);
        assert_eq!(home.directory_etag, "1:1:1");
        assert_eq!(home.members.len(), 2);

        let alice = home.members.iter().find(|m| m.handle == "alice").unwrap();
        assert_eq!(alice.devices.len(), 1);
        assert!(alice.devices[0].is_this_device);
        assert_eq!(alice.devices[0].role, "personal");
        assert_eq!(alice.devices[0].fingerprint.len(), 9); // XXXX-XXXX
        assert_eq!(alice.devices[0].peer_id, owner_dev.public_key().to_hex());

        let bob = home.members.iter().find(|m| m.handle == "bob").unwrap();
        assert_eq!(bob.devices[0].role, "SERVER");
        assert_eq!(bob.devices[0].share_count, Some(1));
        assert_eq!(bob.devices[0].peer_id, server_dev.public_key().to_hex());

        let pending = report
            .pens
            .iter()
            .find(|p| p.pen_slug == "pendingpen")
            .unwrap();
        assert_eq!(pending.status, "pending approval");

        let kicked = report
            .pens
            .iter()
            .find(|p| p.pen_slug == "kickedpen")
            .unwrap();
        assert_eq!(kicked.status, "quarantined");

        // Filter by `--pen homepen`.
        let filtered = build_status_report(
            &state_dir,
            &cfg,
            &state_dir.join("daemon.sock"),
            Some("homepen"),
        )
        .unwrap();
        assert_eq!(filtered.pens.len(), 1);
        assert_eq!(filtered.pens[0].pen_slug, "homepen");

        // #4665 §5 [MUST]: Verify NEITHER plain text NOR JSON leaks ANY secret, private key,
        // owner pubkey, invite ID, grant ID, voucher, proxy password, or raw ANSI/BiDi sequences,
        // and human-readable plain text keeps short fingerprints instead of full 64-hex peer_ids
        // or group_ids (while `--json` intentionally exposes `group_id`, `this_peer_id`, and
        // device `peer_id` for developer CLI/API workflows).
        let plain = render_status_plain(&report);
        let json = serde_json::to_string_pretty(&report).unwrap();

        assert!(
            plain.contains("  Owner: @alice\n"),
            "plain hogman status should display Owner: @<handle> when known:\n{plain}"
        );
        assert!(
            !plain.contains(&gid.to_hex())
                && !plain.contains(&owner_dev.public_key().to_hex())
                && !plain.contains(&server_dev.public_key().to_hex()),
            "human-readable hogman status table must keep short fingerprints only:\n{plain}"
        );
        let parsed_json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let home_json = parsed_json["pens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pen_slug"] == "homepen")
            .unwrap();
        assert_eq!(home_json["group_id"], gid.to_hex());
        assert_eq!(home_json["this_peer_id"], owner_dev.public_key().to_hex());
        assert_eq!(home_json["dir_seq"], 1);
        assert_eq!(home_json["directory_etag"], "1:1:1");
        let emitted_peer_ids: Vec<&str> = home_json["members"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|m| m["devices"].as_array().unwrap())
            .map(|d| d["peer_id"].as_str().expect("peer_id string in status --json"))
            .collect();
        assert!(emitted_peer_ids.contains(&owner_dev.public_key().to_hex().as_str()));
        assert!(emitted_peer_ids.contains(&server_dev.public_key().to_hex().as_str()));

        let forbidden = [
            hex::encode(sk_owner.as_bytes()),
            sk_owner.public_key().to_hex(),
            hex::encode(gmk.as_bytes()),
            grant_id.to_hex(),
            "VOUCHER_SECRET_NONCE_999".to_owned(),
            "VOUCHER_SECRET_SIG_888".to_owned(),
            "proxyuser".to_owned(),
            "TOPSECRET_PROXY_PASS".to_owned(),
            "\x1b".to_owned(),
            "\u{202E}".to_owned(),
        ];
        for secret in &forbidden {
            assert!(
                !plain.contains(secret.as_str()),
                "hogman status plain output MUST NOT contain secret {secret:?}:\n{plain}"
            );
            assert!(
                !json.contains(secret.as_str()),
                "hogman status --json output MUST NOT contain secret {secret:?}:\n{json}"
            );
        }
    }

    #[test]
    fn status_reports_staged_recovery_keys_without_leaking_secrets() {
        let work = TempDirGuard::new("staged");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let kc = open_owner_vault(&state_dir).unwrap();

        let gid = GroupId::generate().unwrap();
        let pk = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            hogman_dag::EntryHash([0x33; 32]),
            "stagedpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x33; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let clean = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(clean.pens[0].staged_recovery_keys.is_empty());

        let staged_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let staged_kem = HybridKemKeyPair::generate().unwrap();
        crate::ops::store_pending_owner_secret_key(&kc, gid, 2, &staged_sk).unwrap();
        crate::ops::store_pending_owner_kem_keypair(&kc, gid, 4, &staged_kem).unwrap();

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let notes = &report.pens[0].staged_recovery_keys;
        assert_eq!(notes.len(), 2);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_key") && n.contains("owner_epoch=2"))
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_kem_key") && n.contains("owner_epoch=4"))
        );

        let plain = render_status_plain(&report);
        let json = serde_json::to_string_pretty(&report).unwrap();
        let sk_hex = hex::encode(staged_sk.as_bytes());
        assert!(!plain.contains(&sk_hex) && !json.contains(&sk_hex));
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn status_warns_on_corrupt_and_unreadable_staged_recovery_keys() {
        let work = TempDirGuard::new("staged-corrupt");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let keys_dir = state_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let gid = GroupId::generate().unwrap();
        let pk = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            hogman_dag::EntryHash([0x33; 32]),
            "corruptpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x33; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let sk_path = keys_dir.join(format!(
            "{}.key",
            OwnerKeySlot::PendingOwnerSigningKey(gid).slot_id()
        ));
        std::fs::write(&sk_path, [0xde, 0xad]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(unix)]
        {
            let kem_path = keys_dir.join(format!(
                "{}.key",
                OwnerKeySlot::PendingOwnerHybridKem(gid).slot_id()
            ));
            let target = state_dir.join("missing-target");
            std::os::unix::fs::symlink(&target, &kem_path).unwrap();
        }

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let notes = &report.pens[0].staged_recovery_keys;
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_key") && n.contains("corrupt or truncated")),
            "notes={notes:?}"
        );
        #[cfg(unix)]
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_kem_key")
                    && n.contains("could not be read safely")),
            "notes={notes:?}"
        );
        let plain = render_status_plain(&report);
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn status_surfaces_corrupt_authority_log_and_corrupt_owner_key_warnings() {
        let work = TempDirGuard::new("corrupt-log-key");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let keys_dir = state_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let gid = GroupId::generate().unwrap();
        let pk = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            hogman_dag::EntryHash([0x44; 32]),
            "warnpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x44; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let log_path = store.authority_log_path(&gid);
        std::fs::write(&log_path, b"not-valid-cbor").unwrap();
        let owner_key_path = keys_dir.join(format!(
            "{}.key",
            OwnerKeySlot::OwnerSigningKey(gid).slot_id()
        ));
        std::fs::write(&owner_key_path, [0x11, 0x22, 0x33]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&owner_key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let warnings = &report.pens[0].warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("authority log") && w.contains("failed to load")),
            "expected authority log warning, got: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("owner key file") && w.contains("corrupt or truncated")),
            "expected owner key warning, got: {warnings:?}"
        );
        let plain = render_status_plain(&report);
        assert!(plain.contains("! Warning:"));
    }

    #[cfg(unix)]
    #[test]
    fn status_reports_api_and_dial_socket_readiness_strictly_readonly() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let work = TempDirGuard::new("ad");
        let state_dir = work.path().to_path_buf();
        let api_dir = crate::daemon::default_api_socket_dir(&state_dir);
        std::fs::create_dir_all(&api_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&api_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let api_sock = crate::daemon::default_api_socket_path(&state_dir);
        let dial_sock = crate::daemon::default_api_dial_socket_path(&state_dir);

        let r0 = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(!r0.api_socket_ready);
        assert!(!r0.dial_socket_ready);

        let _l_api = UnixListener::bind(&api_sock).unwrap();
        std::fs::set_permissions(&api_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _l_dial = UnixListener::bind(&dial_sock).unwrap();
        std::fs::set_permissions(&dial_sock, std::fs::Permissions::from_mode(0o644)).unwrap();

        let r1 = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(r1.api_socket_ready);
        assert!(
            !r1.dial_socket_ready,
            "0644 dial.sock MUST fail closed as not ready"
        );

        std::fs::set_permissions(&dial_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r2 = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(r2.api_socket_ready);
        assert!(r2.dial_socket_ready);
    }

    #[test]
    fn status_escalates_sealed_pen_cert_grant_under_7_days_and_reports_hot_key_backend() {
        use crate::state::{
            OwnerKeySlot, hot_key_backend_name, open_owner_vault, seal_active_hgo1_bundle,
        };
        use hogman_dag::{IssueCertGrantOp, sign_acme_root_grant};

        fn build_case(sealed: bool, remaining_days: i64) -> (StatusReport, GrantId, Ed25519PublicKey) {
            let work = TempDirGuard::new("sealed-grant");
            let state_dir = work.path().join("state");
            let mut store = ClientStore::open(state_dir.clone()).unwrap();

            let sk_owner = Ed25519SecretKey::generate().unwrap();
            let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let host_sk = Ed25519SecretKey::generate().unwrap();
            let host_kem = HybridKemKeyPair::generate().unwrap();
            let host_ek = host_kem.public_key().unwrap();
            let gmk = Gmk::generate().unwrap();
            let now = crate::ops::unix_now_secs();
            let dir = DirectorySnapshot {
                pen_name: "Seal Pen".to_owned(),
                pen_slug: "sealpen".to_owned(),
                ..Default::default()
            };
            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: 1,
                prev_hash: EntryHash::ZERO,
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::Genesis(Box::new(GenesisOp {
                    pk_owner: sk_owner.public_key(),
                    owner_key_alg: SigAlg::Ed25519,
                    pk_recovery: rb.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rb.ek_recovery.clone(),
                    enc_dk_recovery: rb.enc_dk_recovery,
                    initial_device_pubkey: host_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: host_ek.clone(),
                    initial_device_pop: sign_device_pop(&host_sk, &gid, &host_ek).unwrap(),
                    initial_device_is_host: true,
                    initial_device_wrap: wrap_gmk(
                        &gmk,
                        &host_ek,
                        &gid,
                        1,
                        1,
                        &host_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                        .unwrap(),
                    key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                    directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                        .unwrap(),
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: sign_genesis_freshness_attestation(
                        &rb.sk_recovery,
                        gid,
                        now - 10,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let grant_id = GrantId::generate().unwrap();
            let exp = now + remaining_days * 86_400;
            let grant_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: 2,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: host_sk.public_key(),
                    expires_at_unix: exp,
                    ns1_grant_sig: sign_acme_root_grant(
                        &sk_owner,
                        &gid,
                        1,
                        &grant_id,
                        &host_sk.public_key(),
                        exp,
                    ),
                }),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(grant_entry, None).unwrap();

            let mut rec = PenClientRecord::new_active(
                gid,
                state.genesis_hash(),
                "sealpen".to_owned(),
                hogman_dag::DEFAULT_PEN_APEX.to_owned(),
                host_sk.public_key(),
                sk_owner.public_key(),
                rb.pk_recovery,
                1,
                1,
                1,
                state.head_seq(),
                state.head_hash(),
                Url::parse("https://registry.hogman.example").unwrap(),
                Vec::new(),
                Some(dir),
            );
            rec.owner_vault_sealed = sealed;
            rec.cached_host_shares.insert(
                host_sk.public_key(),
                vec![hogman_dag::HostShareEntry {
                    slug: "app".to_owned(),
                    display_name: Some("App".to_owned()),
                    kind: hogman_dag::HostShareKind::Web,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                }],
            );
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();

            let vault = open_owner_vault(&state_dir).unwrap();
            if sealed {
                let sealed_bytes =
                    seal_active_hgo1_bundle(gid, &sk_owner, None, "status-sealed-grant-pw-123")
                        .unwrap();
                vault
                    .write_sealed_active_owner_vault(gid, &sealed_bytes)
                    .unwrap();
            } else {
                vault
                    .store_owner_secret(
                        &OwnerKeySlot::OwnerSigningKey(gid),
                        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                        sk_owner.as_bytes(),
                    )
                    .unwrap();
            }

            let report = build_status_report(
                &state_dir,
                &HogmanConfig::default(),
                &state_dir.join("daemon.sock"),
                None,
            )
            .unwrap();
            (report, grant_id, host_sk.public_key())
        }

        // 1. Unsealed owner pen < 7d -> cert_grant_status = "warn", errors empty.
        let (unsealed_3d, _, _) = build_case(false, 3);
        assert_eq!(unsealed_3d.hot_key_backend, hot_key_backend_name());
        assert_eq!(
            unsealed_3d.pens[0].cert_grant_status.as_deref(),
            Some("warn")
        );
        assert!(unsealed_3d.pens[0].errors.is_empty());
        assert!(!unsealed_3d.pens[0].warnings.is_empty());

        // 2. Sealed active-owner pen 10d (7d..=14d) -> cert_grant_status = "warn", errors empty.
        let (sealed_10d, _, _) = build_case(true, 10);
        assert_eq!(
            sealed_10d.pens[0].cert_grant_status.as_deref(),
            Some("warn")
        );
        assert!(sealed_10d.pens[0].errors.is_empty());
        assert!(!sealed_10d.pens[0].warnings.is_empty());

        // 3. Sealed active-owner pen 3d (< 7d) -> cert_grant_status = "fail", urgent error
        //    surfaced in both plain and JSON with ZERO grant IDs or 64-hex keys in error text.
        let (sealed_3d, grant_id, host_pk) = build_case(true, 3);
        assert_eq!(sealed_3d.pens[0].cert_grant_status.as_deref(), Some("fail"));
        assert_eq!(sealed_3d.pens[0].errors.len(), 1);
        assert!(
            sealed_3d.pens[0].errors[0].contains("hogman grant renew --pen sealpen"),
            "errors={:?}",
            sealed_3d.pens[0].errors
        );
        assert!(!sealed_3d.pens[0].errors[0].contains(&grant_id.to_hex()));
        assert!(!sealed_3d.pens[0].errors[0].contains(&host_pk.to_hex()));

        let plain = render_status_plain(&sealed_3d);
        let json = serde_json::to_string_pretty(&sealed_3d).unwrap();
        assert!(
            plain.contains(&format!("Hot keys:    {}\n", hot_key_backend_name())),
            "plain=\n{plain}"
        );
        assert!(plain.contains("! Error:"), "plain=\n{plain}");
        assert!(
            !plain.contains(&grant_id.to_hex()) && !json.contains(&grant_id.to_hex()),
            "grant_id must never appear in status output"
        );
        assert!(!plain.contains(&host_pk.to_hex()));
        assert!(json.contains("\"cert_grant_status\": \"fail\""));
    }

    #[test]
    fn status_renders_clickable_web_folder_urls_and_game_connect_without_secrets() {
        use hogman_dag::{
            GameProtocol, HostShareEntry, IssueCertGrantOp, sign_acme_root_grant,
        };

        let work = TempDirGuard::new("shares-urls");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_dev = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let other_host = Ed25519SecretKey::generate().unwrap();
        let other_kem = HybridKemKeyPair::generate().unwrap();
        let other_ek = other_kem.public_key().unwrap();
        let inactive_host = Ed25519SecretKey::generate().unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        let grant_id = GrantId::from_bytes([0x88; 16]);
        let mut dir = DirectorySnapshot {
            pen_name: "Home Pen".to_owned(),
            pen_slug: "homepen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            host_dev.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "mac-studio".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            other_host.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "nas-box".to_owned(),
                member_id: None,
            },
        );
        dir.shares.insert(
            "pendingweb--homepen".to_owned(),
            ShareDefinition {
                share_slug: "pendingweb".to_owned(),
                host_pubkey: other_host.public_key(),
                display_name: "Pending Web".to_owned(),
                grant_id: Some(grant_id),
            },
        );
        dir.shares.insert(
            "orphanweb--homepen".to_owned(),
            ShareDefinition {
                share_slug: "orphanweb".to_owned(),
                host_pubkey: inactive_host.public_key(),
                display_name: "Orphan Web".to_owned(),
                grant_id: None,
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: host_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: sign_device_pop(&host_dev, &gid, &host_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &gid, 1, 1, &host_dev.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_other = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: other_host.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: other_ek.clone(),
                device_pop: sign_device_pop(&other_host, &gid, &other_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(&gmk, &other_ek, &gid, 1, 1, &other_host.public_key())
                    .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_other, None).unwrap();

        // Issue active CertGrant ONLY for `host_dev` (`other_host` has no CertGrant).
        let exp = now + 30 * 86_400;
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_dev.public_key(),
                expires_at_unix: exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    1,
                    &grant_id,
                    &host_dev.public_key(),
                    exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(grant_entry, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "homepen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            host_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            Some(dir),
        );
        rec.record_verified_authority_head(&state);
        rec.orphaned_share_slugs = BTreeSet::from(["orphanweb".to_owned()]);
        rec.host_shares_pins
            .insert(host_dev.public_key(), (state.gmk_epoch(), 1));
        rec.cached_host_shares.insert(
            host_dev.public_key(),
            vec![
                HostShareEntry {
                    slug: "photos".to_owned(),
                    display_name: Some("Photos".to_owned()),
                    kind: HostShareKind::Web,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "docs".to_owned(),
                    display_name: Some("Docs".to_owned()),
                    kind: HostShareKind::Folder,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "mcraft".to_owned(),
                    display_name: Some("Minecraft".to_owned()),
                    kind: HostShareKind::Game,
                    game_proto: Some(GameProtocol::Tcp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "internalrpc".to_owned(),
                    display_name: Some("Internal RPC".to_owned()),
                    kind: HostShareKind::Stream,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: true,
                    stream_allow_relay: false,
                },
            ],
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let pen = &report.pens[0];
        let slugs: Vec<&str> = pen.shares.iter().map(|s| s.share_slug.as_str()).collect();
        assert_eq!(slugs, vec!["docs", "pendingweb", "photos"]);
        // Both `mcraft` (Game/UDP+TCP listener) and `internalrpc` (Stream/TCP listener) are
        // counted as listeners (`stream_service_count`), NEVER as browser Shares.
        let alice_dev = pen
            .members
            .iter()
            .flat_map(|m| m.devices.iter())
            .find(|d| d.is_this_device)
            .expect("local host device present");
        assert_eq!(alice_dev.share_count, Some(2));
        assert_eq!(alice_dev.stream_service_count, Some(2));

        let photos = pen.shares.iter().find(|s| s.share_slug == "photos").unwrap();
        assert_eq!(photos.kind, "web");
        assert_eq!(
            photos.url.as_deref(),
            Some("https://photos--homepen.p.hogpen.network/")
        );
        assert!(photos.grant_active);
        assert!(photos.hosted_by_this_device);

        let docs = pen.shares.iter().find(|s| s.share_slug == "docs").unwrap();
        assert_eq!(docs.kind, "folder");
        assert_eq!(
            docs.url.as_deref(),
            Some("https://docs--homepen.p.hogpen.network/")
        );
        assert!(docs.grant_active);

        let pending = pen
            .shares
            .iter()
            .find(|s| s.share_slug == "pendingweb")
            .unwrap();
        assert_eq!(pending.kind, "web");
        assert!(!pending.grant_active);
        assert_eq!(pending.host_handle.as_deref(), Some("bob"));

        let plain = render_status_plain(&report);
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(plain.contains("  Shares:\n"), "plain=\n{plain}");
        assert!(
            plain.contains("https://photos--homepen.p.hogpen.network/"),
            "plain=\n{plain}"
        );
        assert!(
            plain.contains("https://docs--homepen.p.hogpen.network/"),
            "plain=\n{plain}"
        );
        assert!(
            plain.contains("2 shares, 2 streams"),
            "plain should summarize listener count alongside shares:\n{plain}"
        );
        assert!(
            !plain.contains("https://mcraft--homepen"),
            "Game listener must NEVER render https:// URL:\n{plain}"
        );
        assert!(
            !plain.contains("mcraft"),
            "Game listener must be excluded from browser Shares:\n{plain}"
        );
        assert!(
            !plain.contains("internalrpc"),
            "Stream listener must be excluded from browser Shares:\n{plain}"
        );
        assert!(
            plain.contains("cert grant pending"),
            "directory-only share should note pending cert grant:\n{plain}"
        );

        // Zero grant_id or 64-hex host_pubkey in shares JSON or plain output!
        assert!(!plain.contains(&grant_id.to_hex()) && !json.contains(&grant_id.to_hex()));
        assert!(!plain.contains(&host_dev.public_key().to_hex()));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let shares_json_str = serde_json::to_string(&parsed["pens"][0]["shares"]).unwrap();
        assert!(!shares_json_str.contains(&host_dev.public_key().to_hex()));
        assert!(!shares_json_str.contains(&other_host.public_key().to_hex()));
        assert!(!shares_json_str.contains(&grant_id.to_hex()));
        assert!(!shares_json_str.contains("https://mcraft--homepen"));
    }

    #[test]
    fn v0215_status_exposes_phase_b_fields_idle_host_zero_grant_warnings_and_conflict_warnings() {
        use hogman_dag::{HostShareEntry, IssueCertGrantOp, sign_acme_root_grant};

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-status-v0215-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let mut store = ClientStore::open(state_dir.clone()).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_a = Ed25519SecretKey::generate().unwrap();
        let host_a_kem = HybridKemKeyPair::generate().unwrap();
        let host_a_ek = host_a_kem.public_key().unwrap();
        let host_b = Ed25519SecretKey::generate().unwrap();
        let host_b_kem = HybridKemKeyPair::generate().unwrap();
        let host_b_ek = host_b_kem.public_key().unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        let mut dir = DirectorySnapshot {
            pen_name: "Phase B Pen".to_owned(),
            pen_slug: "phasebpen".to_owned(),
            members_can_host: false,
            handles_exhausted_at_unix: Some(1_780_000_000),
            ..Default::default()
        };
        dir.members.insert(
            host_a.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "mac".to_owned(),
                member_id: Some([0x11u8; 16]),
            },
        );
        dir.members.insert(
            host_b.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "nas".to_owned(),
                member_id: Some([0x22u8; 16]),
            },
        );
        dir.retired_handles.insert("former".to_owned(), [0x33u8; 16]);

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: host_a.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_a_ek.clone(),
                initial_device_pop: sign_device_pop(&host_a, &gid, &host_a_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_a_ek, &gid, 1, 1, &host_a.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_b = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: host_b.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: host_b_ek.clone(),
                device_pop: sign_device_pop(&host_b, &gid, &host_b_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(&gmk, &host_b_ek, &gid, 1, 1, &host_b.public_key()).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_b, None).unwrap();

        // Issue expiring (3-day) CertGrants on idle host_a (zero HTTPS shares!) and active host_b (long grant).
        let ga_id = GrantId::generate().unwrap();
        let ga_exp = now + 3 * 86_400;
        let ga_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: ga_id,
                host_pubkey: host_a.public_key(),
                expires_at_unix: ga_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    1,
                    &ga_id,
                    &host_a.public_key(),
                    ga_exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(ga_entry, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "phasebpen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            host_a.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            Some(dir),
        );
        rec.owner_vault_sealed = true;
        store.upsert_pen(rec.clone()).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        // 1. Sealed idle host_a with 3-day grant and ZERO HTTPS shares -> cert_grant_status is None & 0 grant errors!
        let report_idle = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let pen = &report_idle.pens[0];
        assert!(pen.member_ids_active);
        assert!(pen.handles_exhausted);
        assert_eq!(pen.handles_exhausted_at_unix, Some(1_780_000_000));
        assert!(!pen.members_can_host);
        assert_eq!(pen.retired_handles.len(), 1);
        assert_eq!(pen.retired_handles[0].handle, "former");
        assert_eq!(pen.retired_handles[0].member_id, "33".repeat(16));
        assert_eq!(
            pen.cert_grant_status, None,
            "idle host with 0 HTTPS shares must not trigger status cert_grant warning/fail"
        );
        assert!(pen.errors.is_empty());
        assert!(
            pen.warnings
                .iter()
                .any(|w| w.contains("retired handles reached")
                    && w.contains("latched 2026-05-28")
                    && w.contains("--clear-retired-handles")),
            "expected handles_exhausted warning: {:?}",
            pen.warnings
        );

        // 2. Multi-host unpinned share conflict -> surfaced in status warnings!
        let gb_id = GrantId::generate().unwrap();
        let gb_exp = now + 80 * 86_400;
        let gb_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 4,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gb_id,
                host_pubkey: host_b.public_key(),
                expires_at_unix: gb_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    1,
                    &gb_id,
                    &host_b.public_key(),
                    gb_exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(gb_entry, None).unwrap();
        let web_entry = HostShareEntry {
            slug: "plex".to_owned(),
            display_name: None,
            kind: HostShareKind::Web,
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        rec.record_verified_authority_head(&state);
        rec.cached_host_shares
            .insert(host_a.public_key(), vec![web_entry.clone()]);
        rec.cached_host_shares
            .insert(host_b.public_key(), vec![web_entry]);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let report_conflict = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(
            report_conflict.pens[0]
                .warnings
                .iter()
                .any(|w| w.contains("plex") && w.contains("hogman share assign")),
            "expected share conflict warning: {:?}",
            report_conflict.pens[0].warnings
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn status_json_exposes_this_identity_convenience_fields_and_zero_stream_count_on_hosts() {
        let tmp = TempDirGuard::new("status-dx-fields");
        let state_dir = tmp.0.clone();
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();
        let host_dev = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let personal_dev = Ed25519SecretKey::generate().unwrap();
        let personal_kem = HybridKemKeyPair::generate().unwrap();
        let personal_ek = personal_kem.public_key().unwrap();
        let alice_mid = [0x42u8; 16];
        let bob_mid = [0x77u8; 16];

        let mut dir = DirectorySnapshot {
            pen_name: "DX Pen".to_owned(),
            pen_slug: "dxpen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            host_dev.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-srv".to_owned(),
                member_id: Some(alice_mid),
            },
        );
        dir.members.insert(
            personal_dev.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: Some(bob_mid),
            },
        );

        let now = crate::ops::unix_now_secs();
        let genesis = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery,
                initial_device_pubkey: host_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: sign_device_pop(&host_dev, &gid, &host_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &host_ek,
                    &gid,
                    1,
                    1,
                    &host_dev.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &gid,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        let add_bob = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: personal_dev.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: personal_ek.clone(),
                device_pop: sign_device_pop(&personal_dev, &gid, &personal_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(
                    &gmk,
                    &personal_ek,
                    &gid,
                    1,
                    1,
                    &personal_dev.public_key(),
                )
                .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_bob, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "dxpen".to_owned(),
            "p.hogpen.network".to_owned(),
            host_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.example.test").unwrap(),
            Vec::new(),
            Some(dir),
        );
        rec.is_host = true;
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let json_val: serde_json::Value = serde_json::to_value(&report).unwrap();
        let pen_json = &json_val["pens"][0];

        assert_eq!(pen_json["this_handle"], "alice");
        assert_eq!(pen_json["this_member_id"], hex::encode(alice_mid));
        assert_eq!(pen_json["this_is_host"], true);
        assert_eq!(pen_json["stream_service_count"], 0);

        let alice_dev = pen_json["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["handle"] == "alice")
            .unwrap()["devices"][0]
            .clone();
        assert_eq!(alice_dev["is_host"], true);
        assert_eq!(
            alice_dev["stream_service_count"], 0,
            "host entries must emit stream_service_count: 0 unconditionally in status --json"
        );

        let bob_dev = pen_json["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["handle"] == "bob")
            .unwrap()["devices"][0]
            .clone();
        assert_eq!(bob_dev["is_host"], false);
        assert!(
            bob_dev.get("stream_service_count").is_none(),
            "personal non-host devices omit stream_service_count"
        );

        // Plain-text rendering must not clutter "0 shares" with ", 0 streams".
        let plain = render_status_plain(&report);
        assert!(
            !plain.contains("0 streams"),
            "human status output should not print '0 streams':\n{plain}"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
