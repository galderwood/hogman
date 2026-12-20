//! Snapshot builders populating [`AdminDashboardSnapshot`] (full members, Sub-Pens,
//! canonical share FQDNs, and live proxy ports) and [`NativeHostSnapshot`] from
//! [`ClientStore`] + persisted verified Layer-0 authority logs.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use hogman_dag::names::ShareLabel;
use hogman_dag::{AuthorityState, GroupId, SubPenId};

use crate::native_host::{
    MAX_DAEMON_IPC_BYTES, MAX_NATIVE_SHARES_PER_PEN, MAX_OUTGOING_NATIVE_FRAME_BYTES,
    NativeHostSnapshot, NativePenEntry, NativeShareEntry,
};
use crate::ops;
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

use super::autorenew::collect_expiring_cert_grants;

/// Read-only dashboard snapshot of live pen state and membership.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminDashboardSnapshot {
    pub pens: Vec<AdminPenView>,
    pub applied_mutations: Vec<String>,
}

/// Pen summary included in [`AdminDashboardSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPenView {
    pub pen_slug: String,
    pub pen_apex: String,
    pub pen_name: String,
    pub status: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub head_seq: u64,
    pub proxy_port: Option<u16>,
    pub members: Vec<AdminMemberView>,
    pub subpens: Vec<AdminSubPenView>,
    pub shares: Vec<AdminShareView>,
    /// Active host `CertGrant`s expiring within `<= 14d` (`#4416`).
    #[serde(default)]
    pub expiring_cert_grants: Vec<AdminExpiringGrantView>,
    /// Recent local automatic `CertGrant` renewal audit entries (`#4416`).
    #[serde(default)]
    pub auto_renew_audit: Vec<AdminAutoRenewAuditView>,
}

/// Soon-expiring (`<= 14d`) active host `CertGrant` entry (`#4416`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminExpiringGrantView {
    pub grant_id_hex: String,
    pub host_pubkey_hex: String,
    pub scope: String,
    pub expires_at_unix: i64,
    pub remaining_secs: i64,
}

/// Recent automatic `CertGrant` renewal audit entry (`#4416`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAutoRenewAuditView {
    pub timestamp_unix: i64,
    pub old_grant_id_hex: String,
    pub new_grant_id_hex: String,
    pub host_pubkey_hex: String,
    pub scope: String,
    pub expires_at_unix: i64,
}

/// Member summary included in [`AdminPenView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminMemberView {
    pub handle: String,
    pub device_name: String,
    pub device_pubkey_hex: String,
    pub is_host: bool,
}

/// Sub-Pen summary included in [`AdminPenView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSubPenView {
    pub slug: String,
    pub name: String,
    pub member_count: usize,
}

/// Share summary included in [`AdminPenView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminShareView {
    pub share_slug: String,
    pub subpen_slug: Option<String>,
    pub fqdn: String,
    pub display_name: String,
    /// Optional validated HTTPS certificate status read from `0600` `cert_status.json` (`#4441`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_status: Option<String>,
}

/// Builds a populated [`AdminDashboardSnapshot`] from `store`, merging persisted verified
/// Layer-0 `AuthorityState` membership/Sub-Pen data with each pen's decrypted
/// `DirectorySnapshot` and live `proxy_ports`.
pub fn build_admin_dashboard_snapshot(
    store: &mut ClientStore,
    proxy_ports: &HashMap<GroupId, u16>,
) -> AdminDashboardSnapshot {
    let mut records: Vec<PenClientRecord> = store.list_pens().into_iter().cloned().collect();
    records.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let state_dir = store.root_dir().to_path_buf();
    let mut pens = Vec::with_capacity(records.len());
    for rec in &records {
        let authority = store.load_pen_authority_log(&rec.group_id).ok().flatten();
        pens.push(build_admin_pen_view(
            &state_dir,
            rec,
            authority.as_ref(),
            proxy_ports.get(&rec.group_id).copied(),
        ));
    }

    AdminDashboardSnapshot {
        pens,
        applied_mutations: Vec::new(),
    }
}

fn build_admin_pen_view(
    state_dir: &std::path::Path,
    rec: &PenClientRecord,
    authority: Option<&AuthorityState>,
    proxy_port: Option<u16>,
) -> AdminPenView {
    let dir = rec.directory.as_ref();

    // 1. Members: merge AuthorityState::active_devices() with directory.members.
    let mut members = Vec::new();
    if let Some(state) = authority {
        for (pk, dev_rec) in state.active_devices() {
            let pk_hex = pk.to_hex();
            let profile = dir.and_then(|d| d.members.get(pk));
            let handle = profile
                .map(|p| p.handle.clone())
                .unwrap_or_else(|| pk_hex[..12].to_owned());
            let device_name = profile.map(|p| p.device_name.clone()).unwrap_or_else(|| {
                if dev_rec.is_host {
                    "host".to_owned()
                } else {
                    "device".to_owned()
                }
            });
            members.push(AdminMemberView {
                handle,
                device_name,
                device_pubkey_hex: pk_hex,
                is_host: dev_rec.is_host,
            });
        }
    } else if let Some(d) = dir {
        for (pk, profile) in &d.members {
            members.push(AdminMemberView {
                handle: profile.handle.clone(),
                device_name: profile.device_name.clone(),
                device_pubkey_hex: pk.to_hex(),
                is_host: false,
            });
        }
    }
    members.sort_by(|a, b| {
        a.handle
            .cmp(&b.handle)
            .then_with(|| a.device_pubkey_hex.cmp(&b.device_pubkey_hex))
    });

    // 2. Sub-Pens: merge AuthorityState::subpen_members() + subpen_commits() with directory.subpens.
    let mut subpen_map: BTreeMap<SubPenId, AdminSubPenView> = BTreeMap::new();
    if let Some(d) = dir {
        for (sp_id, profile) in &d.subpens {
            let member_count = authority
                .and_then(|st| st.subpen_members().get(sp_id))
                .map_or(0, |s| s.len());
            subpen_map.insert(
                *sp_id,
                AdminSubPenView {
                    slug: profile.slug.clone(),
                    name: profile.name.clone(),
                    member_count,
                },
            );
        }
    }
    if let Some(state) = authority {
        for (sp_id, mems) in state.subpen_members() {
            subpen_map.entry(*sp_id).or_insert_with(|| {
                let short = sp_id.to_hex()[..12].to_owned();
                AdminSubPenView {
                    slug: short.clone(),
                    name: short,
                    member_count: mems.len(),
                }
            });
        }
        for sp_id in state.subpen_commits().keys() {
            subpen_map.entry(*sp_id).or_insert_with(|| {
                let short = sp_id.to_hex()[..12].to_owned();
                AdminSubPenView {
                    slug: short.clone(),
                    name: short,
                    member_count: 0,
                }
            });
        }
    }
    let mut subpens: Vec<AdminSubPenView> = subpen_map.into_values().collect();
    subpens.sort_by(|a, b| a.slug.cmp(&b.slug));

    // 3. Shares: prefer fail-closed `resolve_effective_pen_shares` (merging Owner directory +
    //    verified anti-hijack pinned SignedHostShares) when verified Layer-0 state is present,
    //    and enrich non-game shares with validated local `0600` `cert_status.json` state (#4441).
    let now_unix = ops::unix_now_secs();
    let cert_status_path =
        ops::default_cert_status_path(&ops::default_shares_file_path(state_dir, &rec.group_id));
    let local_cert_status = ops::load_cert_status_file_optional(&cert_status_path)
        .ok()
        .flatten();
    let lookup_cert_status = |fqdn: &str| -> Option<String> {
        let key = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        local_cert_status
            .as_ref()
            .and_then(|f| f.shares.get(&key))
            .map(|st| st.display_summary(now_unix))
    };

    let mut shares = Vec::new();
    if let Some(state) = authority {
        for route in ops::resolve_effective_pen_shares(state, rec, now_unix) {
            let cert_status = if route.kind == hogman_dag::HostShareKind::Game {
                None
            } else {
                lookup_cert_status(&route.fqdn)
            };
            shares.push(AdminShareView {
                share_slug: route.share_slug,
                subpen_slug: route.subpen_slug,
                fqdn: route.fqdn,
                display_name: route.display_name,
                cert_status,
            });
        }
    } else if let Some(d) = dir {
        for (share_key, def) in &d.shares {
            let subpen_slug = match def.subpen_id {
                Some(id) => match d.subpens.get(&id) {
                    Some(sp) => Some(sp.slug.clone()),
                    None => continue,
                },
                None => None,
            };
            let Ok(label) = ShareLabel::new(&def.share_slug, subpen_slug.as_deref(), &rec.pen_slug)
            else {
                continue;
            };
            if share_key.as_str() != label.as_label().as_str() {
                continue;
            }
            let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
                continue;
            };
            let cert_status = lookup_cert_status(&fqdn);
            shares.push(AdminShareView {
                share_slug: def.share_slug.clone(),
                subpen_slug,
                fqdn,
                display_name: def.display_name.clone(),
                cert_status,
            });
        }
    }
    shares.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));

    // 4. Expiring CertGrants (<= 14d remaining) & recent auto-renew audit entries (#4416).
    let expiring_cert_grants = authority
        .map(|st| {
            collect_expiring_cert_grants(st, rec, now_unix)
                .into_iter()
                .map(|g| AdminExpiringGrantView {
                    grant_id_hex: g.grant_id.to_hex(),
                    host_pubkey_hex: g.host_pubkey.to_hex(),
                    scope: g.scope_label,
                    expires_at_unix: g.expires_at_unix,
                    remaining_secs: g.remaining_secs,
                })
                .collect()
        })
        .unwrap_or_default();

    let auto_renew_audit: Vec<AdminAutoRenewAuditView> = rec
        .auto_renew_audit
        .iter()
        .map(|entry| AdminAutoRenewAuditView {
            timestamp_unix: entry.timestamp_unix,
            old_grant_id_hex: entry.old_grant_id.to_hex(),
            new_grant_id_hex: entry.new_grant_id.to_hex(),
            host_pubkey_hex: entry.host_pubkey.to_hex(),
            scope: entry.scope_label.clone(),
            expires_at_unix: entry.expires_at_unix,
        })
        .collect();

    let is_pending = matches!(rec.status, PenLifecycleStatus::Active) && rec.head_seq == 0;
    let effective_port = match &rec.status {
        PenLifecycleStatus::Active if !is_pending => proxy_port,
        _ => None,
    };

    AdminPenView {
        pen_slug: rec.pen_slug.clone(),
        pen_apex: rec.pen_apex.clone(),
        pen_name: dir
            .map(|d| d.pen_name.clone())
            .unwrap_or_else(|| rec.pen_slug.clone()),
        status: match &rec.status {
            PenLifecycleStatus::Active if is_pending => "pending".to_owned(),
            PenLifecycleStatus::Active => "active".to_owned(),
            PenLifecycleStatus::Frozen { equiv_seq } => format!("frozen(seq={equiv_seq})"),
            PenLifecycleStatus::Quarantined { reason, .. } => format!("quarantined({reason})"),
            PenLifecycleStatus::PendingDelete { .. } => "pending_delete".to_owned(),
        },
        owner_epoch: rec.owner_epoch,
        gmk_epoch: rec.gmk_epoch,
        head_seq: rec.head_seq,
        proxy_port: effective_port,
        members,
        subpens,
        shares,
        expiring_cert_grants,
        auto_renew_audit,
    }
}

fn load_verified_authority_readonly(
    store: &ClientStore,
    rec: &PenClientRecord,
) -> Option<AuthorityState> {
    let path = store.authority_log_path(&rec.group_id);
    let _lock = crate::state::acquire_state_lock_shared(store.root_dir()).ok()?;
    if !path.exists() {
        return None;
    }
    let state = crate::state::load_authority_state_from_file_with_pin(
        &path,
        &rec.genesis_hash,
        &rec.genesis_pk_owner,
        rec.min_owner_epoch.max(1),
    )
    .ok()?;
    rec.verify_authority_state(&state).ok()?;
    Some(state)
}

struct NativePenShares {
    shares: Vec<NativeShareEntry>,
    shares_omitted: bool,
    share_count: u32,
}

fn build_native_shares_for_pen(
    store: &ClientStore,
    rec: &PenClientRecord,
    now_unix: i64,
) -> NativePenShares {
    let Some(state) = load_verified_authority_readonly(store, rec) else {
        return NativePenShares {
            shares: Vec::new(),
            shares_omitted: false,
            share_count: 0,
        };
    };
    let mut shares = Vec::new();
    let mut seen_urls = HashSet::new();
    for route in ops::resolve_effective_pen_shares(&state, rec, now_unix) {
        // Only emit shares whose verified SignedHostShares metadata explicitly confirms an
        // HTTP(S) kind (`Web` or `Folder`). Shares with missing/invalid host metadata or
        // `Game` shares fail closed and are excluded from the browser extension snapshot.
        if !route.has_verified_host_metadata
            || !matches!(
                route.kind,
                hogman_dag::HostShareKind::Web | hogman_dag::HostShareKind::Folder
            )
        {
            continue;
        }
        // Fail closed for Sub-Pen shares when this device is not a verified Sub-Pen member or
        // admin, matching LivePenRouteTable::resolve_at.
        if let Some(sp_id) = route.subpen_id {
            let is_member_or_admin = state
                .subpen_members()
                .get(&sp_id)
                .is_some_and(|m| m.contains(&rec.device_pubkey))
                || state
                    .subpen_admins()
                    .get(&sp_id)
                    .is_some_and(|a| a.contains(&rec.device_pubkey));
            if !is_member_or_admin {
                continue;
            }
        }
        let trimmed_display = route.display_name.trim();
        let display_name = if trimmed_display.is_empty() {
            route.share_slug.clone()
        } else {
            trimmed_display.to_owned()
        };
        let Ok(entry) = NativeShareEntry::new(
            route.share_slug,
            display_name,
            route.subpen_slug,
            &rec.pen_slug,
            &rec.pen_apex,
        ) else {
            continue;
        };
        if entry.url != route.url || !seen_urls.insert(entry.url.clone()) {
            continue;
        }
        shares.push(entry);
    }
    let total_count = shares.len();
    if total_count > MAX_NATIVE_SHARES_PER_PEN {
        return NativePenShares {
            shares: Vec::new(),
            shares_omitted: true,
            share_count: u32::try_from(total_count).unwrap_or(u32::MAX),
        };
    }
    shares.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.display_name.cmp(&b.display_name))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.subpen.cmp(&b.subpen))
            .then_with(|| a.url.cmp(&b.url))
    });
    let share_count = u32::try_from(shares.len()).unwrap_or(u32::MAX);
    NativePenShares {
        shares,
        shares_omitted: false,
        share_count,
    }
}

/// Builds a strictly read-only V2 [`NativeHostSnapshot`] for Chrome/Firefox Native Messaging.
///
/// Active running pens expose their ephemeral loopback `port` (`1024..=65535`) with `up: true`,
/// plus verified read-only HTTP(S) Web/Folder shares resolved from Layer-0 authority state,
/// GMK-decrypted directory, and anti-hijack pinned `SignedHostShares` (excluding Game shares).
/// Quarantined or Frozen pens emit `port: 0, up: false, quarantined: true` with empty shares.
pub fn build_native_host_snapshot(
    store: &ClientStore,
    active_ports: &HashMap<GroupId, u16>,
) -> NativeHostSnapshot {
    let mut records: Vec<&PenClientRecord> = store.list_pens();
    records.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let now_unix = ops::unix_now_secs();
    let mut entries = Vec::with_capacity(records.len());
    for rec in records {
        let is_quarantined_or_frozen = matches!(
            rec.status,
            PenLifecycleStatus::Quarantined { .. }
                | PenLifecycleStatus::Frozen { .. }
                | PenLifecycleStatus::PendingDelete { .. }
        );
        let is_pending = matches!(rec.status, PenLifecycleStatus::Active) && rec.head_seq == 0;
        let (port, up, quarantined) = if is_quarantined_or_frozen {
            (0, false, true)
        } else if is_pending {
            (0, false, false)
        } else if let Some(&p) = active_ports.get(&rec.group_id).filter(|&&p| p >= 1024) {
            (p, true, false)
        } else {
            (0, false, false)
        };

        if let Ok(mut entry) =
            NativePenEntry::new(rec.pen_slug.clone(), rec.pen_apex.clone(), port, up)
        {
            entry.quarantined = quarantined;
            if up && !quarantined {
                let pen_shares = build_native_shares_for_pen(store, rec, now_unix);
                entry.shares = pen_shares.shares;
                entry.shares_omitted = pen_shares.shares_omitted;
                entry.share_count = pen_shares.share_count;
            }
            entries.push(entry);
        }
    }

    let mut snap = NativeHostSnapshot::v2(entries);
    snap.omit_shares_to_fit(MAX_DAEMON_IPC_BYTES.min(MAX_OUTGOING_NATIVE_FRAME_BYTES));
    snap
}
