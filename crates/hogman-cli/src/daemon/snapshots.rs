//! Snapshot builders populating [`AdminDashboardSnapshot`] (members,
//! canonical share FQDNs, and live proxy ports) and [`NativeHostSnapshot`] from
//! [`ClientStore`] + persisted verified Layer-0 authority logs.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, GameProtocol, GroupId,
    HostShareKind, LogOp, normalize_member_handle,
};

use crate::native_host::{
    MAX_DAEMON_IPC_BYTES, MAX_NATIVE_SHARES_PER_PEN, MAX_OUTGOING_NATIVE_FRAME_BYTES,
    NativeHostSnapshot, NativePenEntry, NativeShareEntry,
};
use crate::ops;
use crate::state::{
    ClientStore, InboxKind, KeychainSlot, PenClientRecord, PenLifecycleStatus, PendingNotice,
    ValidatedAuthorityCache, list_agent_results, list_inbox_entries, list_sealed_secrets,
    read_private_file_bounded_readonly,
};

use super::autorenew::collect_expiring_cert_grants;

/// Read-only dashboard snapshot of live pen state and membership.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminDashboardSnapshot {
    pub pens: Vec<AdminPenView>,
    pub applied_mutations: Vec<String>,
    /// Non-fatal local state or verification errors encountered while assembling the snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Pen summary included in [`AdminDashboardSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPenView {
    #[serde(default)]
    pub group_id_hex: String,
    pub pen_slug: String,
    pub pen_apex: String,
    pub pen_name: String,
    pub status: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub head_seq: u64,
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub local_is_owner: bool,
    #[serde(default)]
    pub local_is_host: bool,
    #[serde(default)]
    pub self_revokes_since_gmk_rotation: usize,
    #[serde(default)]
    pub staged_recovery_keys: Vec<String>,
    #[serde(default)]
    pub pending_notices: Vec<AdminPendingNoticeView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_at_unix: Option<i64>,
    #[serde(default)]
    pub revoked_device_count: usize,
    pub members: Vec<AdminMemberView>,
    pub shares: Vec<AdminShareView>,
    #[serde(default)]
    pub inbox_messages: Vec<AdminInboxMessageView>,
    #[serde(default)]
    pub sealed_secrets: Vec<AdminSealedSecretView>,
    #[serde(default)]
    pub agent_results: Vec<AdminAgentResultView>,
    /// Active host `CertGrant`s expiring within `<= 14d` (`#4416`).
    #[serde(default)]
    pub expiring_cert_grants: Vec<AdminExpiringGrantView>,
    /// Recent local automatic `CertGrant` renewal audit entries (`#4416`).
    #[serde(default)]
    pub auto_renew_audit: Vec<AdminAutoRenewAuditView>,
}

/// Safe read-only projection of a persisted [`PendingNotice`] (`#4665` §2):
/// exposes ONLY notice kind, display handle/device name, and short fingerprint
/// (`XXXX-XXXX`), NEVER full 64-hex keys or secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPendingNoticeView {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_count: Option<u64>,
}

/// Local verified PO Box text message (`direct_text`, `shout`, or `pinned_shout`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInboxMessageView {
    pub kind_label: String,
    pub sender_handle: String,
    pub sender_pubkey_hex: String,
    pub msg_id_hex: String,
    pub sent_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shout_seq: Option<u64>,
    pub body_text: String,
    #[serde(default)]
    pub pinned: bool,
}

/// Metadata-only summary of a local sealed-at-rest `SecretDrop` (NEVER opens or reads
/// secret ciphertext or plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSealedSecretView {
    pub msg_id_hex: String,
    pub sender_handle: String,
    pub sender_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at_unix: Option<i64>,
    pub expires_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

/// Metadata-only summary of a local raw `AgentResult` blob (NEVER reads raw `.bin` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAgentResultView {
    pub msg_id_hex: String,
    pub sender_handle: String,
    pub sender_pubkey_hex: String,
    pub sent_at_unix: i64,
    pub size_bytes: u64,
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
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub is_this_device: bool,
    #[serde(default)]
    pub is_owner_handle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_cert_grant_expires_at_unix: Option<i64>,
    #[serde(default)]
    pub auto_renew_enabled: bool,
    #[serde(default)]
    pub share_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub stream_service_count: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_share_kind() -> HostShareKind {
    HostShareKind::Web
}

/// Share summary included in [`AdminPenView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminShareView {
    pub share_slug: String,
    pub fqdn: String,
    pub display_name: String,
    #[serde(default = "default_share_kind")]
    pub kind: HostShareKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<GameProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,
    /// Display-only hint for [`HostShareKind::Stream`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub stream_http_identity: bool,
    /// Display-only hint for [`HostShareKind::Stream`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub stream_allow_relay: bool,
    #[serde(default)]
    pub host_pubkey_hex: String,
    #[serde(default)]
    pub host_device_name: String,
    #[serde(default)]
    pub hosted_by_this_device: bool,
    /// Local upstream target (`upstream_url`, `root_dir`, or `backend_addr`), populated ONLY
    /// when `hosted_by_this_device == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_target: Option<String>,
    /// Optional validated HTTPS certificate status read from `0600` `cert_status.json` (`#4441`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_status: Option<String>,
}

fn check_local_owner_readonly(
    state_dir: &Path,
    group_id: GroupId,
    active_pk_owner: &Ed25519PublicKey,
) -> Result<bool, String> {
    let slot = KeychainSlot::owner_key(group_id);
    let key_path = state_dir
        .join("keys")
        .join(format!("{}.key", slot.slot_id()));
    let bytes = match read_private_file_bounded_readonly(&key_path, 64) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(false),
        Err(err) => {
            return Err(format!(
                "owner key file '{}' could not be read safely ({err})",
                key_path.display()
            ));
        }
    };
    let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()).map(Zeroizing::new) else {
        return Err(format!(
            "owner key file '{}' is corrupt or truncated (expected 32 bytes, got {})",
            key_path.display(),
            bytes.len()
        ));
    };
    let sk = Ed25519SecretKey::from_bytes(*arr);
    Ok(sk.public_key() == *active_pk_owner)
}

fn collect_staged_recovery_keys(
    state_dir: &Path,
    group_id: GroupId,
    current_owner_epoch: u64,
) -> Vec<String> {
    let mut staged = Vec::new();
    let inspect_staged = |slot: KeychainSlot, label: &str| -> Option<String> {
        let p = state_dir
            .join("keys")
            .join(format!("{}.key", slot.slot_id()));
        match read_private_file_bounded_readonly(&p, 8192) {
            Ok(None) => None,
            Ok(Some(bytes)) => match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()) {
                Some(arr) => {
                    let target_epoch = u64::from_be_bytes(arr);
                    Some(format!(
                        "{label} staged for owner_epoch={target_epoch} (current={current_owner_epoch})"
                    ))
                }
                None => Some(format!(
                    "{label} file is corrupt or truncated (expected >= 8 bytes, got {})",
                    bytes.len()
                )),
            },
            Err(err) => Some(format!("{label} file could not be read safely ({err})")),
        }
    };
    if let Some(note) = inspect_staged(
        KeychainSlot::pending_owner_key(group_id),
        "pending_owner_key",
    ) {
        staged.push(note);
    }
    if let Some(note) = inspect_staged(
        KeychainSlot::pending_owner_kem_key(group_id),
        "pending_owner_kem_key",
    ) {
        staged.push(note);
    }
    staged
}

fn build_pending_notice_views(notices: &[PendingNotice]) -> Vec<AdminPendingNoticeView> {
    notices
        .iter()
        .map(|notice| match notice {
            PendingNotice::NewMemberDevice {
                handle,
                device_name,
                device_pubkey_hex,
                fingerprint,
            } => {
                let short_fp = match Ed25519PublicKey::from_hex(device_pubkey_hex) {
                    Ok(pk) => ops::format_short_device_fingerprint(&pk),
                    Err(_) => fingerprint.chars().take(9).collect(),
                };
                AdminPendingNoticeView {
                    kind: "new_member_device".to_owned(),
                    handle: Some(handle.clone()),
                    device_name: Some(device_name.clone()),
                    short_fingerprint: Some(short_fp),
                    overflow_count: None,
                }
            }
            PendingNotice::NewMemberDeviceOverflow { count } => AdminPendingNoticeView {
                kind: "new_member_device_overflow".to_owned(),
                handle: None,
                device_name: None,
                short_fingerprint: None,
                overflow_count: Some(*count),
            },
            PendingNotice::HostingEnabled => AdminPendingNoticeView {
                kind: "hosting_enabled".to_owned(),
                handle: None,
                device_name: None,
                short_fingerprint: None,
                overflow_count: None,
            },
        })
        .collect()
}

fn resolve_host_device_name(dir: Option<&DirectorySnapshot>, host_pk: &Ed25519PublicKey) -> String {
    if let Some(profile) = dir.and_then(|d| d.members.get(host_pk))
        && !profile.device_name.trim().is_empty()
    {
        return profile.device_name.clone();
    }
    let pk_hex = host_pk.to_hex();
    pk_hex[..12].to_owned()
}

fn resolve_sender_handle(dir: Option<&DirectorySnapshot>, sender_pk_hex: &str) -> String {
    if let Some(d) = dir
        && let Ok(pk) = Ed25519PublicKey::from_hex(sender_pk_hex)
        && let Some(profile) = d.members.get(&pk)
    {
        return profile.handle.clone();
    }
    sender_pk_hex.chars().take(12).collect()
}

fn format_local_share_upstream(spec: &ops::LocalShareSpec) -> Option<String> {
    match spec.kind {
        ops::LocalShareKind::Web => spec.upstream_url.clone(),
        ops::LocalShareKind::Folder => spec.root_dir.as_ref().map(|p| p.display().to_string()),
        ops::LocalShareKind::Game => spec.backend_addr.clone(),
    }
}

fn is_lower_hex_of_len(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sealed_secret_size_bytes_metadata_only(
    state_dir: &Path,
    group_id: &GroupId,
    sender_pubkey_hex: &str,
    msg_id_hex: &str,
) -> Option<u64> {
    if !is_lower_hex_of_len(sender_pubkey_hex, 64) || !is_lower_hex_of_len(msg_id_hex, 32) {
        return None;
    }
    let path = state_dir
        .join("pobox")
        .join(group_id.to_hex())
        .join("sealed_secrets")
        .join(format!("{sender_pubkey_hex}_{msg_id_hex}.cbor"));
    // Strictly `lstat` (`symlink_metadata`) ONLY — never opens or reads ciphertext/plaintext.
    let meta = std::fs::symlink_metadata(&path).ok()?;
    meta.file_type().is_file().then_some(meta.len())
}

/// Builds a populated [`AdminDashboardSnapshot`] from `store` in a single pass per pen,
/// merging persisted verified Layer-0 `AuthorityState` membership/grant data with each pen's
/// decrypted `DirectorySnapshot`, local `0600` `shares.json`/`cert_status.json`, local PO Box
/// inbox/metadata, staged recovery key status, and live `proxy_ports`.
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

    let mut pens = Vec::with_capacity(records.len());
    let mut warnings = Vec::new();
    for rec in &records {
        let authority = match store.load_pen_authority_log(&rec.group_id) {
            Ok(auth) => auth,
            Err(err) => {
                warnings.push(format!(
                    "pen '{}': failed loading authority log ({err})",
                    rec.pen_slug
                ));
                None
            }
        };
        pens.push(build_admin_pen_view(
            store,
            rec,
            authority.as_ref(),
            proxy_ports.get(&rec.group_id).copied(),
            &mut warnings,
        ));
    }

    AdminDashboardSnapshot {
        pens,
        applied_mutations: Vec::new(),
        warnings,
    }
}

/// Daemon variant of [`build_admin_dashboard_snapshot`] sharing a [`ValidatedAuthorityCache`]
/// so steady-state snapshot builds reuse warm validated `AuthorityState` instances.
pub(crate) fn build_admin_dashboard_snapshot_with_cache(
    store: &ClientStore,
    proxy_ports: &HashMap<GroupId, u16>,
    authority_cache: &ValidatedAuthorityCache,
) -> AdminDashboardSnapshot {
    let mut records: Vec<PenClientRecord> = store.list_pens().into_iter().cloned().collect();
    records.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let mut pens = Vec::with_capacity(records.len());
    let mut warnings = Vec::new();
    for rec in &records {
        let authority = match authority_cache.get_or_load_readonly(store, rec) {
            Ok(auth) => auth,
            Err(err) => {
                warnings.push(format!(
                    "pen '{}': failed loading authority log ({err})",
                    rec.pen_slug
                ));
                None
            }
        };
        pens.push(build_admin_pen_view(
            store,
            rec,
            authority.as_deref(),
            proxy_ports.get(&rec.group_id).copied(),
            &mut warnings,
        ));
    }

    AdminDashboardSnapshot {
        pens,
        applied_mutations: Vec::new(),
        warnings,
    }
}

fn build_admin_pen_view(
    store: &ClientStore,
    rec: &PenClientRecord,
    authority: Option<&AuthorityState>,
    proxy_port: Option<u16>,
    warnings: &mut Vec<String>,
) -> AdminPenView {
    let state_dir = store.root_dir();
    let dir = rec.directory.as_ref();
    let now_unix = ops::unix_now_secs();

    let effective_pk_owner = authority.map_or(rec.pk_owner, AuthorityState::pk_owner);
    let effective_owner_epoch = authority.map_or(rec.owner_epoch, AuthorityState::owner_epoch);
    let effective_gmk_epoch = authority.map_or(rec.gmk_epoch, AuthorityState::gmk_epoch);
    let effective_head_seq = authority.map_or(rec.head_seq, AuthorityState::head_seq);

    let local_is_owner =
        match check_local_owner_readonly(state_dir, rec.group_id, &effective_pk_owner) {
            Ok(true) => true,
            Ok(false) => rec.device_pubkey == effective_pk_owner,
            Err(err) => {
                warnings.push(format!("pen '{}': {err}", rec.pen_slug));
                rec.device_pubkey == effective_pk_owner
            }
        };
    let local_is_host = authority.is_some_and(|st| st.is_host_active(&rec.device_pubkey));

    // 1. Shares: prefer fail-closed `resolve_effective_pen_shares` (merging Owner directory +
    //    verified anti-hijack pinned SignedHostShares) when verified Layer-0 state is present,
    //    enrich non-game shares with validated local `0600` `cert_status.json` state (#4441),
    //    and enrich locally hosted shares with local `0600` `shares.json` upstream targets.
    let shares_path = ops::default_shares_file_path(state_dir, &rec.group_id);
    let cert_status_path = ops::default_cert_status_path(&shares_path);
    let local_cert_status = match ops::load_cert_status_file_optional(&cert_status_path) {
        Ok(st) => st,
        Err(err) => {
            warnings.push(format!(
                "pen '{}': failed loading {} ({err})",
                rec.pen_slug,
                cert_status_path.display()
            ));
            None
        }
    };
    let local_shares_file = match ops::load_local_shares_file_optional(&shares_path) {
        Ok(file) => file,
        Err(err) => {
            warnings.push(format!(
                "pen '{}': failed loading {} ({err})",
                rec.pen_slug,
                shares_path.display()
            ));
            None
        }
    };
    let streams_path = ops::default_streams_file_path(state_dir, &rec.group_id);
    let local_streams_file = match ops::LocalStreamsFile::load_from_file_optional(&streams_path) {
        Ok(file) => file,
        Err(err) => {
            warnings.push(format!(
                "pen '{}': failed loading {} ({err})",
                rec.pen_slug,
                streams_path.display()
            ));
            None
        }
    };
    let lookup_cert_status = |fqdn: &str| -> Option<String> {
        let key = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        local_cert_status
            .as_ref()
            .and_then(|f| f.shares.get(&key))
            .map(|st| st.display_summary(now_unix))
    };
    let lookup_local_upstream = |slug: &str| -> Option<String> {
        local_shares_file
            .as_ref()
            .and_then(|f| f.shares.iter().find(|s| s.slug == slug))
            .and_then(format_local_share_upstream)
    };
    let lookup_local_stream_target = |slug: &str| -> Option<String> {
        local_streams_file
            .as_ref()
            .and_then(|f| f.streams.iter().find(|s| s.service == slug))
            .and_then(|s| {
                s.target_tcp
                    .map(|a| a.to_string())
                    .or_else(|| s.target_unix.clone())
            })
    };

    let mut shares = Vec::new();
    if let Some(state) = authority {
        for route in ops::resolve_effective_pen_shares(state, rec, now_unix) {
            let hosted_by_this_device = route.host_pubkey == rec.device_pubkey;
            let cert_status = if !route.kind.requires_cert_grant() {
                None
            } else {
                lookup_cert_status(&route.fqdn)
            };
            let upstream_target = if hosted_by_this_device {
                lookup_local_upstream(&route.share_slug)
            } else {
                None
            };
            shares.push(AdminShareView {
                share_slug: route.share_slug,
                fqdn: route.fqdn,
                display_name: route.display_name,
                kind: route.kind,
                game_proto: route.game_proto,
                default_port: route.default_port,
                stream_http_identity: false,
                stream_allow_relay: false,
                host_pubkey_hex: route.host_pubkey.to_hex(),
                host_device_name: resolve_host_device_name(dir, &route.host_pubkey),
                hosted_by_this_device,
                upstream_target,
                cert_status,
            });
        }
        for svc in ops::resolve_effective_stream_services(state, rec) {
            let hosted_by_this_device = svc.local_owned;
            let upstream_target = if hosted_by_this_device {
                lookup_local_stream_target(&svc.slug)
            } else {
                None
            };
            shares.push(AdminShareView {
                share_slug: svc.slug.clone(),
                // Stream services NEVER have an HTTPS FQDN (`RT-4`, `RT-9`).
                fqdn: String::new(),
                display_name: svc.slug,
                kind: HostShareKind::Stream,
                game_proto: None,
                default_port: None,
                stream_http_identity: svc.http_identity,
                stream_allow_relay: svc.allow_relay,
                host_pubkey_hex: svc.host_peer_id.to_hex(),
                host_device_name: resolve_host_device_name(dir, &svc.host_peer_id),
                hosted_by_this_device,
                upstream_target,
                cert_status: None,
            });
        }
    } else if let Some(d) = dir {
        for (share_key, def) in &d.shares {
            let Ok(label) = ShareLabel::new(&def.share_slug, &rec.pen_slug) else {
                continue;
            };
            if share_key.as_str() != label.as_label().as_str() {
                continue;
            }
            let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
                continue;
            };
            let matching_host_entry =
                rec.cached_host_shares
                    .get(&def.host_pubkey)
                    .and_then(|entries| {
                        entries.iter().find(|e| {
                            e.slug == def.share_slug
                                && e.kind != HostShareKind::Stream
                                && e.validate().is_ok()
                        })
                    });
            let (kind, game_proto, default_port) = match matching_host_entry {
                Some(e) => (e.kind, e.game_proto, e.default_port),
                None => (HostShareKind::Web, None, None),
            };
            let hosted_by_this_device = def.host_pubkey == rec.device_pubkey;
            let cert_status = if !kind.requires_cert_grant() {
                None
            } else {
                lookup_cert_status(&fqdn)
            };
            let upstream_target = if hosted_by_this_device {
                lookup_local_upstream(&def.share_slug)
            } else {
                None
            };
            shares.push(AdminShareView {
                share_slug: def.share_slug.clone(),
                fqdn,
                display_name: def.display_name.clone(),
                kind,
                game_proto,
                default_port,
                stream_http_identity: false,
                stream_allow_relay: false,
                host_pubkey_hex: def.host_pubkey.to_hex(),
                host_device_name: resolve_host_device_name(dir, &def.host_pubkey),
                hosted_by_this_device,
                upstream_target,
                cert_status,
            });
        }
    }
    shares.sort_by(|a, b| {
        (a.kind == HostShareKind::Stream)
            .cmp(&(b.kind == HostShareKind::Stream))
            .then_with(|| a.fqdn.cmp(&b.fqdn))
            .then_with(|| a.share_slug.cmp(&b.share_slug))
            .then_with(|| a.host_pubkey_hex.cmp(&b.host_pubkey_hex))
    });

    let mut shares_by_host: HashMap<&str, usize> = HashMap::new();
    let mut streams_by_host: HashMap<&str, usize> = HashMap::new();
    for share in &shares {
        if share.kind == HostShareKind::Stream {
            *streams_by_host
                .entry(share.host_pubkey_hex.as_str())
                .or_insert(0) += 1;
        } else {
            *shares_by_host
                .entry(share.host_pubkey_hex.as_str())
                .or_insert(0) += 1;
        }
    }

    // 2. Members: merge AuthorityState::active_devices() with directory.members.
    let owner_norm_handle: Option<String> = dir.and_then(|d| {
        if local_is_owner
            && let Some(h) = d
                .members
                .get(&rec.device_pubkey)
                .and_then(|p| normalize_member_handle(&p.handle).ok())
        {
            return Some(h);
        }
        if let Some(h) = d
            .members
            .get(&effective_pk_owner)
            .and_then(|p| normalize_member_handle(&p.handle).ok())
        {
            return Some(h);
        }
        if let Some(state) = authority
            && state.owner_epoch() == 1
            && let Some(entry) = state.entry(1)
            && let LogOp::Genesis(ref g) = entry.body.op
            && state
                .active_devices()
                .contains_key(&g.initial_device_pubkey)
        {
            return d
                .members
                .get(&g.initial_device_pubkey)
                .and_then(|p| normalize_member_handle(&p.handle).ok());
        }
        None
    });

    let mut members = Vec::new();
    if let Some(state) = authority {
        let grants_allowed = !rec.is_quarantined()
            && !rec.is_pending_delete()
            && !state.is_frozen()
            && !state.is_pending_delete();
        for (pk, dev_rec) in state.active_devices() {
            let pk_hex = pk.to_hex();
            let is_host = dev_rec.is_host && state.is_host_active(pk);
            let profile = dir.and_then(|d| d.members.get(pk));
            let handle = profile
                .map(|p| p.handle.clone())
                .unwrap_or_else(|| pk_hex[..12].to_owned());
            let device_name = profile.map(|p| p.device_name.clone()).unwrap_or_else(|| {
                if is_host {
                    "host".to_owned()
                } else {
                    "device".to_owned()
                }
            });
            let is_this_device = *pk == rec.device_pubkey;
            let member_norm_handle = profile.and_then(|p| normalize_member_handle(&p.handle).ok());
            let is_owner_handle = *pk == effective_pk_owner
                || (local_is_owner && is_this_device)
                || (owner_norm_handle.is_some() && member_norm_handle == owner_norm_handle);
            let active_cert_grant_expires_at_unix = if grants_allowed && is_host {
                ops::active_cert_grant_expiry_for_scope(state, pk, now_unix)
            } else {
                None
            };
            let auto_renew_enabled = grants_allowed
                && is_host
                && rec.auto_renew_grants.iter().any(|g| {
                    g.host_pubkey == *pk
                        && state.active_grants().get(&g.grant_id).is_some_and(|live| {
                            state.is_grant_valid(live) && live.host_pubkey == *pk
                        })
                });
            let share_count = shares_by_host.get(pk_hex.as_str()).copied().unwrap_or(0);
            let stream_service_count = streams_by_host.get(pk_hex.as_str()).copied().unwrap_or(0);
            members.push(AdminMemberView {
                handle,
                device_name,
                device_pubkey_hex: pk_hex,
                is_host,
                fingerprint: ops::format_device_fingerprint(pk),
                is_this_device,
                is_owner_handle,
                active_cert_grant_expires_at_unix,
                auto_renew_enabled,
                share_count,
                stream_service_count,
            });
        }
    } else if let Some(d) = dir {
        for (pk, profile) in &d.members {
            let pk_hex = pk.to_hex();
            let is_this_device = *pk == rec.device_pubkey;
            let member_norm_handle = normalize_member_handle(&profile.handle).ok();
            let is_owner_handle = *pk == effective_pk_owner
                || (local_is_owner && is_this_device)
                || (owner_norm_handle.is_some() && member_norm_handle == owner_norm_handle);
            let share_count = shares_by_host.get(pk_hex.as_str()).copied().unwrap_or(0);
            let stream_service_count = streams_by_host.get(pk_hex.as_str()).copied().unwrap_or(0);
            members.push(AdminMemberView {
                handle: profile.handle.clone(),
                device_name: profile.device_name.clone(),
                device_pubkey_hex: pk_hex,
                is_host: false,
                fingerprint: ops::format_device_fingerprint(pk),
                is_this_device,
                is_owner_handle,
                active_cert_grant_expires_at_unix: None,
                auto_renew_enabled: false,
                share_count,
                stream_service_count,
            });
        }
    }
    members.sort_by(|a, b| {
        a.handle
            .cmp(&b.handle)
            .then_with(|| a.device_pubkey_hex.cmp(&b.device_pubkey_hex))
    });

    // 3. Local PO Box inbox messages + strictly metadata-only sealed secrets & agent results.
    let mut inbox_messages = match list_inbox_entries(store, &rec.group_id) {
        Ok(entries) => entries
            .into_iter()
            .map(|entry| {
                let (kind_label, pinned) = match entry.kind {
                    InboxKind::DirectText => ("direct_text".to_owned(), false),
                    InboxKind::Shout => ("shout".to_owned(), false),
                    InboxKind::PinnedShout => ("pinned_shout".to_owned(), true),
                };
                let sender_handle = resolve_sender_handle(dir, &entry.sender_pubkey_hex);
                AdminInboxMessageView {
                    kind_label,
                    sender_handle,
                    sender_pubkey_hex: entry.sender_pubkey_hex,
                    msg_id_hex: entry.msg_id_hex,
                    sent_at_unix: entry.sent_at_unix,
                    shout_seq: entry.shout_seq,
                    body_text: entry.body_text,
                    pinned,
                }
            })
            .collect::<Vec<_>>(),
        Err(err) => {
            warnings.push(format!(
                "pen '{}': failed loading local PO Box inbox ({err})",
                rec.pen_slug
            ));
            Vec::new()
        }
    };
    inbox_messages.sort_by(|a, b| {
        a.sent_at_unix
            .cmp(&b.sent_at_unix)
            .then_with(|| a.shout_seq.cmp(&b.shout_seq))
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });

    let mut sealed_secrets = match list_sealed_secrets(store, &rec.group_id) {
        Ok(entries) => entries
            .into_iter()
            .map(|entry| {
                let sender_handle = resolve_sender_handle(dir, &entry.sender_pubkey_hex);
                let size_bytes = sealed_secret_size_bytes_metadata_only(
                    state_dir,
                    &rec.group_id,
                    &entry.sender_pubkey_hex,
                    &entry.msg_id_hex,
                );
                AdminSealedSecretView {
                    msg_id_hex: entry.msg_id_hex,
                    sender_handle,
                    sender_pubkey_hex: entry.sender_pubkey_hex,
                    sent_at_unix: None,
                    expires_at_unix: entry.expires_at_unix,
                    size_bytes,
                }
            })
            .collect::<Vec<_>>(),
        Err(err) => {
            warnings.push(format!(
                "pen '{}': failed loading local sealed secrets index ({err})",
                rec.pen_slug
            ));
            Vec::new()
        }
    };
    sealed_secrets.sort_by(|a, b| {
        a.expires_at_unix
            .cmp(&b.expires_at_unix)
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });

    let mut agent_results = match list_agent_results(store, &rec.group_id) {
        Ok(entries) => entries
            .into_iter()
            .map(|entry| {
                let sender_handle = resolve_sender_handle(dir, &entry.sender_pubkey_hex);
                AdminAgentResultView {
                    msg_id_hex: entry.msg_id_hex,
                    sender_handle,
                    sender_pubkey_hex: entry.sender_pubkey_hex,
                    sent_at_unix: entry.sent_at_unix,
                    size_bytes: u64::try_from(entry.byte_len).unwrap_or(u64::MAX),
                }
            })
            .collect::<Vec<_>>(),
        Err(err) => {
            warnings.push(format!(
                "pen '{}': failed loading local agent results index ({err})",
                rec.pen_slug
            ));
            Vec::new()
        }
    };
    agent_results.sort_by(|a, b| {
        a.sent_at_unix
            .cmp(&b.sent_at_unix)
            .then_with(|| a.sender_pubkey_hex.cmp(&b.sender_pubkey_hex))
            .then_with(|| a.msg_id_hex.cmp(&b.msg_id_hex))
    });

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

    let self_revokes_since_gmk_rotation = if local_is_owner {
        authority.map_or(0, ops::count_self_revokes_since_last_gmk_rotation)
    } else {
        0
    };
    let staged_recovery_keys =
        collect_staged_recovery_keys(state_dir, rec.group_id, effective_owner_epoch);
    let pending_notices = build_pending_notice_views(&rec.pending_notices);
    let delete_at_unix = match &rec.status {
        PenLifecycleStatus::PendingDelete { delete_at_unix, .. } => *delete_at_unix,
        _ => None,
    };
    let revoked_device_count = authority.map_or_else(
        || rec.revoked_pubkeys.len(),
        |st| st.revoked_pubkeys().len(),
    );

    let is_pending = matches!(rec.status, PenLifecycleStatus::Active) && effective_head_seq == 0;
    let effective_port = match &rec.status {
        PenLifecycleStatus::Active if !is_pending => proxy_port,
        _ => None,
    };

    AdminPenView {
        group_id_hex: rec.group_id.to_hex(),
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
        owner_epoch: effective_owner_epoch,
        gmk_epoch: effective_gmk_epoch,
        head_seq: effective_head_seq,
        proxy_port: effective_port,
        local_is_owner,
        local_is_host,
        self_revokes_since_gmk_rotation,
        staged_recovery_keys,
        pending_notices,
        delete_at_unix,
        revoked_device_count,
        members,
        shares,
        inbox_messages,
        sealed_secrets,
        agent_results,
        expiring_cert_grants,
        auto_renew_audit,
    }
}

fn load_verified_authority_readonly(
    store: &ClientStore,
    rec: &PenClientRecord,
    authority_cache: Option<&ValidatedAuthorityCache>,
) -> Option<Arc<AuthorityState>> {
    let _lock = match crate::state::acquire_state_lock_shared(store.root_dir()) {
        Ok(lock) => lock,
        Err(err) => {
            tracing::warn!(
                group_id = %rec.group_id.to_hex(),
                pen = %rec.pen_slug,
                %err,
                "failed acquiring shared state lock while reading verified authority log for snapshot"
            );
            return None;
        }
    };
    if let Some(cache) = authority_cache {
        return match cache.get_or_load_readonly(store, rec) {
            Ok(state) => state,
            Err(err) => {
                tracing::warn!(
                    group_id = %rec.group_id.to_hex(),
                    pen = %rec.pen_slug,
                    %err,
                    "failed loading cached verified authority log for daemon snapshot"
                );
                None
            }
        };
    }
    let path = store.authority_log_path(&rec.group_id);
    if !path.exists() {
        return None;
    }
    let state = match crate::state::load_authority_state_from_file_with_pin(
        &path,
        &rec.genesis_hash,
        &rec.genesis_pk_owner,
        rec.min_owner_epoch.max(1),
    ) {
        Ok(state) => state,
        Err(err) => {
            tracing::warn!(
                group_id = %rec.group_id.to_hex(),
                pen = %rec.pen_slug,
                %err,
                "failed loading pinned authority log for daemon snapshot"
            );
            return None;
        }
    };
    if let Err(err) = rec.verify_authority_state(&state) {
        tracing::warn!(
            group_id = %rec.group_id.to_hex(),
            pen = %rec.pen_slug,
            %err,
            "authority state failed pin verification while building daemon snapshot"
        );
        return None;
    }
    Some(Arc::new(state))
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
    authority_cache: Option<&ValidatedAuthorityCache>,
) -> NativePenShares {
    let Some(state) = load_verified_authority_readonly(store, rec, authority_cache) else {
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
        // `Game`/`Stream` kinds fail closed and are excluded from the browser extension snapshot.
        if !route.has_verified_host_metadata || !route.kind.has_https_url() {
            continue;
        }
        let trimmed_display = route.display_name.trim();
        let display_name = if trimmed_display.is_empty() {
            route.share_slug.clone()
        } else {
            trimmed_display.to_owned()
        };
        let Ok(entry) =
            NativeShareEntry::new(route.share_slug, display_name, &rec.pen_slug, &rec.pen_apex)
        else {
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
    build_native_host_snapshot_with_cache(store, active_ports, None)
}

/// Daemon variant of [`build_native_host_snapshot`] sharing an optional
/// [`ValidatedAuthorityCache`].
pub(crate) fn build_native_host_snapshot_with_cache(
    store: &ClientStore,
    active_ports: &HashMap<GroupId, u16>,
    authority_cache: Option<&ValidatedAuthorityCache>,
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
                let pen_shares =
                    build_native_shares_for_pen(store, rec, now_unix, authority_cache);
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
