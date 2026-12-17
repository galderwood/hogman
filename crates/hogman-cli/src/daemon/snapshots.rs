//! Snapshot builders populating [`AdminDashboardSnapshot`] (full members, Sub-Pens,
//! canonical share FQDNs, and live proxy ports) and [`NativeHostSnapshot`] from
//! [`ClientStore`] + persisted verified Layer-0 authority logs.

use std::collections::{BTreeMap, HashMap};

use hogman_dag::names::ShareLabel;
use hogman_dag::{AuthorityState, GroupId, SubPenId};

use crate::admin_ui::{
    AdminDashboardSnapshot, AdminMemberView, AdminPenView, AdminShareView, AdminSubPenView,
};
use crate::native_host::{NativeHostSnapshot, NativePenEntry};
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

/// Builds a populated [`AdminDashboardSnapshot`] from `store`, merging persisted verified
/// Layer-0 `AuthorityState` membership/Sub-Pen data with each pen's decrypted
/// `DirectorySnapshot` and live `proxy_ports`.
pub fn build_admin_dashboard_snapshot(
    store: &mut ClientStore,
    proxy_ports: &HashMap<GroupId, u16>,
) -> AdminDashboardSnapshot {
    let mut records: Vec<PenClientRecord> = store.list_pens().into_iter().cloned().collect();
    records.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug).then_with(|| a.group_id.cmp(&b.group_id)));

    let mut pens = Vec::with_capacity(records.len());
    for rec in &records {
        let authority = store.load_pen_authority_log(&rec.group_id).ok().flatten();
        pens.push(build_admin_pen_view(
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
            let device_name = profile
                .map(|p| p.device_name.clone())
                .unwrap_or_else(|| {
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

    // 3. Shares: map directory.shares into canonical AdminShareView entries,
    // dropping any entry whose validated ShareLabel or FQDN fails to construct.
    let mut shares = Vec::new();
    if let Some(d) = dir {
        for (share_key, def) in &d.shares {
            let subpen_slug = match def.subpen_id {
                Some(id) => match d.subpens.get(&id) {
                    Some(sp) => Some(sp.slug.clone()),
                    None => continue,
                },
                None => None,
            };
            let Ok(label) =
                ShareLabel::new(&def.share_slug, subpen_slug.as_deref(), &rec.pen_slug)
            else {
                continue;
            };
            if share_key.as_str() != label.as_label().as_str() {
                continue;
            }
            let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
                continue;
            };
            shares.push(AdminShareView {
                share_slug: def.share_slug.clone(),
                subpen_slug,
                fqdn,
                display_name: def.display_name.clone(),
            });
        }
    }
    shares.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));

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
        },
        owner_epoch: rec.owner_epoch,
        gmk_epoch: rec.gmk_epoch,
        head_seq: rec.head_seq,
        proxy_port: effective_port,
        members,
        subpens,
        shares,
    }
}

/// Builds a strictly read-only V2 [`NativeHostSnapshot`] for Chrome/Firefox Native Messaging.
///
/// Active running pens expose their ephemeral loopback `port` (`1024..=65535`) with `up: true`.
/// Quarantined or Frozen pens emit `port: 0, up: false, quarantined: true`.
pub fn build_native_host_snapshot(
    store: &ClientStore,
    active_ports: &HashMap<GroupId, u16>,
) -> NativeHostSnapshot {
    let mut records: Vec<&PenClientRecord> = store.list_pens();
    records.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug).then_with(|| a.group_id.cmp(&b.group_id)));

    let mut entries = Vec::with_capacity(records.len());
    for rec in records {
        let is_quarantined_or_frozen = matches!(
            rec.status,
            PenLifecycleStatus::Quarantined { .. } | PenLifecycleStatus::Frozen { .. }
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

        if let Ok(mut entry) = NativePenEntry::new(rec.pen_slug.clone(), rec.pen_apex.clone(), port, up)
        {
            entry.quarantined = quarantined;
            entries.push(entry);
        }
    }

    NativeHostSnapshot::v2(entries)
}
