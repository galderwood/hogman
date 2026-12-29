//! Unified fail-closed share routing (`resolve_effective_pen_shares`), anti-hijack host pinning
//! (`#4395`), effective share listing, and Direct-Only Game share resolution (`resolve_game_share`,
//! `#4417`, `#4420`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::bail;
use serde::Serialize;
use tracing::{info, warn};

use hogman_dag::names::{ShareLabel, validate_share_slug};
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, GameProtocol, Gmk, GroupId, HOST_SHARES_MIN_GAME_PORT,
    HostShareKind, LogOp, SignedHostShares, verify_and_decrypt_host_shares,
};

use crate::state::{ClientStore, PenClientRecord, canonical_share_scope_key};

use super::server::format_short_device_fingerprint;
use super::resolve::PenTarget;
use super::share_target_validation::is_denied_game_port;
use super::{resolve_pen, unix_now_secs};

/// Single fail-closed resolved share route shared by `daemon/resolver.rs`,
/// `daemon/snapshots.rs`, share listing, and `resolve_game_share`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedShareRoute {
    pub scope_key: String,
    pub share_slug: String,
    pub fqdn: String,
    pub url: String,
    pub display_name: String,
    pub kind: HostShareKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<GameProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,
    pub host_pubkey: Ed25519PublicKey,
    pub grant_expires_at_unix: i64,
    pub from_owner_directory: bool,
    pub has_verified_host_metadata: bool,
}

/// Verified Direct-Only `ALPN_GAME` share metadata returned by [`resolve_game_share`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedGameShare {
    pub fqdn: String,
    pub share_slug: String,
    pub host_pubkey: Ed25519PublicKey,
    pub game_proto: GameProtocol,
    pub default_port: Option<u16>,
}

/// Verified `ALPN_STREAM` service entry discovered from a host's GMK-encrypted
/// [`SignedHostShares`] (`HostShareKind::Stream = 4`, `RT-4`).
///
/// Strictly separated from [`ResolvedShareRoute`]: keyed by `(host_peer_id, slug)`, requires ONLY
/// active Layer-0 `is_host_active` + verified `SignedHostShares` at the current `gmk_epoch` (zero
/// `CertGrant` and zero TOFU single-host restriction, because multiple hosts may legitimately
/// advertise the same stream slug and callers disambiguate via `--peer`).
///
/// `http_identity` and `allow_relay` are strictly display-only hints (`RT-9`); CLI and daemon
/// MUST NEVER auto-enable `--http` or `--allow-relay` from them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedStreamService {
    pub slug: String,
    pub host_peer_id: Ed25519PublicKey,
    pub host_handle: Option<String>,
    pub host_device_name: Option<String>,
    pub http_identity: bool,
    pub allow_relay: bool,
    pub local_owned: bool,
}

/// Returns the Layer-0 log sequence at which `host_pk` was added (`Genesis`, `AddDevice`, or
/// `Relink`), used as deterministic tie-breaker for initial unpinned share discovery (`#4395`).
pub fn host_add_seq(state: &AuthorityState, host_pk: &Ed25519PublicKey) -> u64 {
    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        let matched = match &entry.body.op {
            LogOp::Genesis(g) => g.initial_device_pubkey == *host_pk,
            LogOp::AddDevice(a) => a.device_pubkey == *host_pk,
            LogOp::Relink(r) => r.new_device_pubkey == *host_pk,
            _ => false,
        };
        if matched {
            return seq;
        }
    }
    u64::MAX
}

/// Returns the latest expiry timestamp among all active, non-revoked, non-expired Layer-0
/// `CertGrant`s held by `host_pk`.
pub fn active_cert_grant_expiry_for_scope(
    state: &AuthorityState,
    host_pk: &Ed25519PublicKey,
    now_unix: i64,
) -> Option<i64> {
    if state.is_frozen() || state.is_pending_delete() || !state.is_host_active(host_pk) {
        return None;
    }
    let mut best_expiry: Option<i64> = None;
    for (_, grant) in state.effective_active_grants() {
        if grant.host_pubkey != *host_pk || grant.expires_at_unix <= now_unix {
            continue;
        }
        best_expiry =
            Some(best_expiry.map_or(grant.expires_at_unix, |e| e.max(grant.expires_at_unix)));
    }
    best_expiry
}

/// Diagnostic describing a multi-host share-slug collision or shadowing attempt (`#6389` #2).
///
/// - When `pinned_host == None && !orphaned`: `>= 2` active eligible hosts advertise the same
///   unpinned non-owner-assigned share slug — routing fails closed until the owner resolves it
///   with `hogman share assign <slug> --device <host>`.
/// - When `pinned_host == Some(pk)`: one or more non-pinned hosts are shadowing a pinned slug.
/// - When `orphaned == true`: one or more hosts are advertising an orphaned slug awaiting owner
///   reassignment via `hogman share assign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShareSlugConflict {
    pub scope_key: String,
    pub share_slug: String,
    pub competing_hosts: Vec<Ed25519PublicKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_host: Option<Ed25519PublicKey>,
    pub orphaned: bool,
}

/// Returns `true` iff `host_pk` currently advertises or hosts `>= 1` HTTPS (`Web` or `Folder`)
/// share that requires a Layer-0 ACME `CertGrant` (`v0.2.15` §3.3 / `RT-6`).
///
/// Used to gate background `CertGrant` auto-renewal, `hogman grant renew`, and `status`/`doctor`
/// expiry alerts so idle desktop member hosts produce zero renewal churn and zero false warnings.
pub fn host_has_active_https_shares(
    rec: &PenClientRecord,
    state_dir: Option<&Path>,
    host_pk: &Ed25519PublicKey,
) -> bool {
    // 1. Verified decrypted SignedHostShares for `host_pk` contains >= 1 Web or Folder entry.
    if rec.cached_host_shares.get(host_pk).is_some_and(|entries| {
        entries
            .iter()
            .any(|e| e.kind.requires_cert_grant() && e.validate().is_ok())
    }) {
        return true;
    }
    // 2. Owner DirectorySnapshot.shares binds a share to `host_pk` (unless host metadata
    //    explicitly classifies it as non-HTTPS).
    if let Some(ref dir) = rec.directory {
        for def in dir.shares.values() {
            if def.host_pubkey != *host_pk {
                continue;
            }
            let explicitly_non_https = rec
                .cached_host_shares
                .get(host_pk)
                .and_then(|entries| entries.iter().find(|e| e.slug == def.share_slug))
                .is_some_and(|e| !e.kind.requires_cert_grant());
            if !explicitly_non_https {
                return true;
            }
        }
    }
    // 3. For this local device itself, also inspect local `shares.json` so a freshly added
    //    local HTTPS share triggers renewal even before registry round-trip completes.
    if *host_pk == rec.device_pubkey
        && let Some(sd) = state_dir
    {
        let shares_path = super::default_shares_file_path(sd, &rec.group_id);
        if let Ok(Some(file)) = super::load_local_shares_file_optional(&shares_path)
            && file.shares.iter().any(|s| {
                matches!(
                    s.kind,
                    super::LocalShareKind::Web | super::LocalShareKind::Folder
                )
            })
        {
            return true;
        }
    }
    false
}

fn format_host_label_for_tofu(rec: &PenClientRecord, host_pk: &Ed25519PublicKey) -> String {
    let fp = format_short_device_fingerprint(host_pk);
    match rec.directory.as_ref().and_then(|d| d.members.get(host_pk)) {
        Some(p) => format!("@{}/{} [{fp}]", p.handle, p.device_name),
        None => format!("[{fp}]"),
    }
}

/// Deterministically detects multi-host unpinned share-slug collisions and shadowing attempts
/// against existing pinned or orphaned slugs (`#6389` #2).
pub fn detect_share_slug_conflicts(
    state: &AuthorityState,
    rec: &PenClientRecord,
    now_unix: i64,
) -> Vec<ShareSlugConflict> {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
    {
        return Vec::new();
    }

    let mut owner_claimed_keys: BTreeSet<String> = BTreeSet::new();
    if let Some(ref dir) = rec.directory {
        for (share_key, def) in &dir.shares {
            if let Ok(label) = ShareLabel::new(&def.share_slug, &rec.pen_slug)
                && share_key.as_str() == label.as_label().as_str()
            {
                owner_claimed_keys.insert(canonical_share_scope_key(&def.share_slug));
            }
        }
    }

    let mut advertisers: BTreeMap<String, (String, BTreeSet<Ed25519PublicKey>)> = BTreeMap::new();
    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.kind == HostShareKind::Stream || entry.validate().is_err() {
                continue;
            }
            if entry.kind.requires_cert_grant()
                && active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).is_none()
            {
                continue;
            }
            let scope_key = canonical_share_scope_key(&entry.slug);
            if owner_claimed_keys.contains(&scope_key) {
                continue;
            }
            let (_, set) = advertisers
                .entry(scope_key)
                .or_insert_with(|| (entry.slug.clone(), BTreeSet::new()));
            set.insert(host_pk);
        }
    }

    let mut conflicts = Vec::new();
    for (scope_key, (share_slug, host_set)) in advertisers {
        if rec.orphaned_share_slugs.contains(&scope_key) {
            if !host_set.is_empty() {
                let mut hosts: Vec<Ed25519PublicKey> = host_set.into_iter().collect();
                hosts.sort_by_key(|pk| (host_add_seq(state, pk), *pk));
                conflicts.push(ShareSlugConflict {
                    scope_key,
                    share_slug,
                    competing_hosts: hosts,
                    pinned_host: None,
                    orphaned: true,
                });
            }
        } else if let Some(&pinned_pk) = rec.pinned_share_hosts.get(&scope_key) {
            let mut shadowers: Vec<Ed25519PublicKey> = host_set
                .into_iter()
                .filter(|pk| *pk != pinned_pk)
                .collect();
            if !shadowers.is_empty() {
                shadowers.sort_by_key(|pk| (host_add_seq(state, pk), *pk));
                conflicts.push(ShareSlugConflict {
                    scope_key,
                    share_slug,
                    competing_hosts: shadowers,
                    pinned_host: Some(pinned_pk),
                    orphaned: false,
                });
            }
        } else if host_set.len() >= 2 {
            let mut hosts: Vec<Ed25519PublicKey> = host_set.into_iter().collect();
            hosts.sort_by_key(|pk| (host_add_seq(state, pk), *pk));
            conflicts.push(ShareSlugConflict {
                scope_key,
                share_slug,
                competing_hosts: hosts,
                pinned_host: None,
                orphaned: false,
            });
        }
    }
    conflicts
}

/// Computes all currently routable shares for a pen, enforcing ALL THREE fail-closed rules
/// identically for `daemon/resolver.rs`, `daemon/snapshots.rs`, share listing, and
/// `resolve_game_share`:
///
/// 1. `state.is_host_active(&host_pubkey)`
/// 2. Active non-expired, non-revoked Layer-0 `CertGrant` for HTTPS share kinds (`Web` / `Folder`);
///    `HostShareKind::Game` requires ONLY `state.is_host_active` (`requires_cert_grant() == false`)
/// 3. Exact host ownership matching Owner `DirectorySnapshot` (always takes precedence) OR
///    anti-hijack pinned `SignedHostShares` host (NEVER routing to another host that merely
///    holds a valid cert for that slug, and failing closed on multi-host unpinned slug collisions
///    per `#6389` #2!).
pub fn resolve_effective_pen_shares(
    state: &AuthorityState,
    rec: &PenClientRecord,
    now_unix: i64,
) -> Vec<ResolvedShareRoute> {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
    {
        return Vec::new();
    }
    let dir = rec.directory.as_ref();
    let mut resolved: BTreeMap<String, ResolvedShareRoute> = BTreeMap::new();
    let mut owner_claimed_keys: BTreeSet<String> = BTreeSet::new();

    // Pass 1: Owner DirectorySnapshot entries ALWAYS take precedence (#4395).
    if let Some(d) = dir {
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
            let scope_key = canonical_share_scope_key(&def.share_slug);
            // Claim scope_key even if owner's host is currently ineligible so no other host can hijack it!
            owner_claimed_keys.insert(scope_key.clone());

            if !state.is_host_active(&def.host_pubkey) {
                continue;
            }

            // Optional metadata enrichment strictly from the SAME owning host's SignedHostShares
            // (strictly ignoring `HostShareKind::Stream` entries per `RT-4`).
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
            let (kind, game_proto, default_port, has_verified_host_metadata) =
                match matching_host_entry {
                    Some(e) => (e.kind, e.game_proto, e.default_port, true),
                    None => (HostShareKind::Web, None, None, false),
                };

            let grant_expires_at_unix = if kind.requires_cert_grant() {
                let Some(exp) =
                    active_cert_grant_expiry_for_scope(state, &def.host_pubkey, now_unix)
                else {
                    continue;
                };
                exp
            } else {
                active_cert_grant_expiry_for_scope(state, &def.host_pubkey, now_unix).unwrap_or(0)
            };

            resolved.insert(
                scope_key.clone(),
                ResolvedShareRoute {
                    scope_key,
                    share_slug: def.share_slug.clone(),
                    url: format!("https://{fqdn}/"),
                    fqdn,
                    display_name: def.display_name.clone(),
                    kind,
                    game_proto,
                    default_port,
                    host_pubkey: def.host_pubkey,
                    grant_expires_at_unix,
                    from_owner_directory: true,
                    has_verified_host_metadata,
                },
            );
        }
    }

    // Build single-advertiser winner map for any unpinned scope_key advertised in
    // cached_host_shares. Multi-host unpinned collisions (2+ distinct active eligible hosts)
    // FAIL CLOSED (`#6389` #2) instead of letting a lower `host_add_seq` host hijack the slug!
    let mut unpinned_advertisers: BTreeMap<String, BTreeSet<Ed25519PublicKey>> = BTreeMap::new();
    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.kind == HostShareKind::Stream || entry.validate().is_err() {
                continue;
            }
            let scope_key = canonical_share_scope_key(&entry.slug);
            if owner_claimed_keys.contains(&scope_key)
                || rec.pinned_share_hosts.contains_key(&scope_key)
                || rec.orphaned_share_slugs.contains(&scope_key)
            {
                continue;
            }
            if entry.kind.requires_cert_grant()
                && active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).is_none()
            {
                continue;
            }
            unpinned_advertisers
                .entry(scope_key)
                .or_default()
                .insert(host_pk);
        }
    }
    let mut unpinned_winner: BTreeMap<String, Ed25519PublicKey> = BTreeMap::new();
    for (scope_key, hosts) in unpinned_advertisers {
        if hosts.len() == 1
            && let Some(&winner) = hosts.iter().next()
        {
            unpinned_winner.insert(scope_key, winner);
        } else if hosts.len() >= 2 {
            let candidates: Vec<String> = hosts
                .iter()
                .map(|pk| format_host_label_for_tofu(rec, pk))
                .collect();
            warn!(
                pen = %rec.pen_slug,
                share_slug = %scope_key,
                competing_hosts = %candidates.join(", "),
                "refusing unpinned share slug advertised by multiple hosts (ShareSlugConflict); resolve with `hogman share assign {} --device <host> --pen {}`",
                scope_key,
                rec.pen_slug
            );
        }
    }

    // Pass 2: Verified decrypted SignedHostShares enforcing anti-hijack host pinning (#4395).
    // Strictly skips `HostShareKind::Stream` entries (`RT-4`) so streams NEVER enter
    // `LivePenRouteTable`, `BlindConnectProxy`, `NativeHostSnapshot`, or `api.sock` `shares[]`.
    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.kind == HostShareKind::Stream || entry.validate().is_err() {
                continue;
            }
            let scope_key = canonical_share_scope_key(&entry.slug);
            if owner_claimed_keys.contains(&scope_key)
                || rec.orphaned_share_slugs.contains(&scope_key)
            {
                continue;
            }

            // Anti-hijack pin check: if pinned to another host, NEVER route here (even if pinned
            // host dropped the slug and this host holds a valid cert!).
            if let Some(&pinned_pk) = rec.pinned_share_hosts.get(&scope_key) {
                if pinned_pk != host_pk {
                    warn!(
                        pen = %rec.pen_slug,
                        share_slug = %entry.slug,
                        pinned_host = %format_host_label_for_tofu(rec, &pinned_pk),
                        shadowing_host = %format_host_label_for_tofu(rec, &host_pk),
                        "ignoring non-pinned host shadowing pinned share slug"
                    );
                    continue;
                }
            } else if unpinned_winner.get(&scope_key) != Some(&host_pk) {
                continue;
            }

            let grant_expires_at_unix = if entry.kind.requires_cert_grant() {
                let Some(exp) = active_cert_grant_expiry_for_scope(state, &host_pk, now_unix)
                else {
                    continue;
                };
                exp
            } else {
                active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).unwrap_or(0)
            };

            let Ok(label) = ShareLabel::new(&entry.slug, &rec.pen_slug) else {
                continue;
            };
            let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
                continue;
            };

            resolved.insert(
                scope_key.clone(),
                ResolvedShareRoute {
                    scope_key,
                    share_slug: entry.slug.clone(),
                    url: format!("https://{fqdn}/"),
                    fqdn,
                    display_name: entry
                        .display_name
                        .clone()
                        .unwrap_or_else(|| entry.slug.clone()),
                    kind: entry.kind,
                    game_proto: entry.game_proto,
                    default_port: entry.default_port,
                    host_pubkey: host_pk,
                    grant_expires_at_unix,
                    from_owner_directory: false,
                    has_verified_host_metadata: true,
                },
            );
        }
    }

    let mut out: Vec<ResolvedShareRoute> = resolved.into_values().collect();
    out.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));
    out
}

/// Resolves all advertised `ALPN_STREAM` services (`HostShareKind::Stream = 4`) for a pen,
/// strictly separate from [`resolve_effective_pen_shares`] (`RT-4`):
///
/// 1. Pen must be active (not frozen, pending delete, or quarantined).
/// 2. Advertising host must be active in verified Layer-0 (`state.is_host_active(&host_pk)`).
/// 3. Host's `SignedHostShares` pin must match the current `state.gmk_epoch()` (zero stale-epoch
///    entries survive GMK rotation).
/// 4. Zero `CertGrant` required and zero single-host TOFU / orphan restriction: multiple active
///    hosts MAY advertise the same stream slug (keyed by `(host_pubkey, slug)` and returned
///    deterministically sorted by `(slug, host_pubkey)`).
pub fn resolve_effective_stream_services(
    state: &AuthorityState,
    rec: &PenClientRecord,
) -> Vec<ResolvedStreamService> {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
    {
        return Vec::new();
    }
    let current_gmk_epoch = state.gmk_epoch();
    if rec.gmk_epoch != current_gmk_epoch {
        return Vec::new();
    }
    let dir = rec.directory.as_ref();
    let mut resolved: BTreeMap<(String, Ed25519PublicKey), ResolvedStreamService> = BTreeMap::new();

    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        let Some(&(pinned_epoch, _)) = rec.host_shares_pins.get(&host_pk) else {
            continue;
        };
        if pinned_epoch != current_gmk_epoch {
            continue;
        }
        let profile = dir.and_then(|d| d.members.get(&host_pk));
        let host_handle = profile.map(|p| p.handle.clone());
        let host_device_name = profile.map(|p| p.device_name.clone());
        let local_owned = host_pk == rec.device_pubkey;

        for entry in entries {
            if entry.kind != HostShareKind::Stream || entry.validate().is_err() {
                continue;
            }
            resolved.insert(
                (entry.slug.clone(), host_pk),
                ResolvedStreamService {
                    slug: entry.slug.clone(),
                    host_peer_id: host_pk,
                    host_handle: host_handle.clone(),
                    host_device_name: host_device_name.clone(),
                    http_identity: entry.stream_http_identity,
                    allow_relay: entry.stream_allow_relay,
                    local_owned,
                },
            );
        }
    }

    resolved.into_values().collect()
}

/// Verifies, decrypts, rollback-pins, and merges fetched [`SignedHostShares`] into
/// `updated_rec`, prunes revoked/inactive entries & `auto_renew_grants`, and updates
/// `pinned_share_hosts` without ever transferring an existing pin on host drop (`#4395`).
pub fn apply_fetched_host_shares_and_pins(
    state: &AuthorityState,
    prev_owner_epoch: u64,
    prev_gmk_epoch: u64,
    updated_rec: &mut PenClientRecord,
    gmk: &Gmk,
    fetched_host_shares: Vec<SignedHostShares>,
    now_unix: i64,
) -> anyhow::Result<()> {
    let cur_owner_epoch = state.owner_epoch();
    let cur_gmk_epoch = state.gmk_epoch();

    if cur_owner_epoch > prev_owner_epoch {
        updated_rec.auto_renew_grants.clear();
        updated_rec.reset_host_shares_for_new_epoch();
    } else if cur_gmk_epoch > prev_gmk_epoch {
        updated_rec.reset_host_shares_for_new_epoch();
    }

    // Prune pins & cached shares for hosts no longer active in verified Layer-0.
    updated_rec
        .host_shares_pins
        .retain(|pk, _| state.is_host_active(pk));
    updated_rec
        .cached_host_shares
        .retain(|pk, _| state.is_host_active(pk));

    let group_id = state.group_id();
    for signed in fetched_host_shares {
        if signed.group_id != group_id {
            continue;
        }
        if !state.is_host_active(&signed.host_pubkey) {
            continue;
        }
        if signed.gmk_epoch != cur_gmk_epoch {
            continue;
        }
        if let Some(&(pinned_ep, pinned_seq)) =
            updated_rec.host_shares_pins.get(&signed.host_pubkey)
            && pinned_ep == cur_gmk_epoch
            && signed.shares_seq < pinned_seq
        {
            bail!(
                "host_shares rollback detected for host {}: registry returned shares_seq {} < pinned {} in gmk_epoch {}",
                signed.host_pubkey.to_hex(),
                signed.shares_seq,
                pinned_seq,
                cur_gmk_epoch
            );
        }
        let payload =
            match verify_and_decrypt_host_shares(gmk, &group_id, &signed.host_pubkey, &signed) {
                Ok(p) => p,
                Err(err) => {
                    warn!(
                        group_id = %group_id.to_hex(),
                        host_pubkey = %signed.host_pubkey.to_hex(),
                        %err,
                        "ignoring SignedHostShares blob that failed GMK decryption or validation"
                    );
                    continue;
                }
            };
        if payload.gmk_epoch != cur_gmk_epoch || payload.shares_seq != signed.shares_seq {
            continue;
        }
        updated_rec
            .host_shares_pins
            .insert(signed.host_pubkey, (cur_gmk_epoch, payload.shares_seq));
        updated_rec
            .cached_host_shares
            .insert(signed.host_pubkey, payload.shares);
    }

    // Prune local auto-renew records if grant was revoked, host demoted, or pen frozen.
    updated_rec.prune_auto_renew_against_state(state);

    // Update anti-hijack share pins (#4395, I-155):
    // Step A: Move pins pointing to revoked/inactive hosts into `orphaned_share_slugs` (keeping
    //         pins for still-active hosts, including across GMK rotations).
    // Step B: Owner-signed DirectorySnapshot.shares entries take precedence: active-host bindings
    //         update `pinned_share_hosts` and clear `orphaned_share_slugs`.
    updated_rec.reconcile_share_pins_with_state(state);

    // Step C: For truly unpinned and non-orphaned shares discovered from SignedHostShares:
    // - If exactly ONE authorized active host advertises the slug, TOFU-pin it and display the
    //   hosting `@handle/device [XXXX-XXXX]`.
    // - If TWO OR MORE active eligible hosts advertise the same unpinned slug, FAIL CLOSED
    //   (`#6389` #2) — do NOT auto-pin lowest `host_add_seq`; require `hogman share assign`!
    // - NEVER transfer an existing pin on host drop/grant expiry, NEVER TOFU-pin an orphaned
    //   slug, and NEVER pin `HostShareKind::Stream` entries (`RT-4`)!
    let mut unpinned_advertisers: BTreeMap<String, BTreeSet<Ed25519PublicKey>> = BTreeMap::new();
    for (&host_pk, entries) in &updated_rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.kind == HostShareKind::Stream || entry.validate().is_err() {
                continue;
            }
            let scope_key = canonical_share_scope_key(&entry.slug);
            if updated_rec.pinned_share_hosts.contains_key(&scope_key)
                || updated_rec.orphaned_share_slugs.contains(&scope_key)
            {
                continue;
            }
            if entry.kind.requires_cert_grant()
                && active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).is_none()
            {
                continue;
            }
            unpinned_advertisers
                .entry(scope_key)
                .or_default()
                .insert(host_pk);
        }
    }
    for (scope_key, hosts) in unpinned_advertisers {
        if hosts.len() == 1
            && let Some(&winner) = hosts.iter().next()
        {
            let host_label = format_host_label_for_tofu(updated_rec, &winner);
            info!(
                pen = %updated_rec.pen_slug,
                share_slug = %scope_key,
                host = %host_label,
                "Pinned share '{}' -> {} (first TOFU discovery)",
                scope_key,
                host_label
            );
            updated_rec.pinned_share_hosts.insert(scope_key, winner);
        } else if hosts.len() >= 2 {
            let candidates: Vec<String> = hosts
                .iter()
                .map(|pk| format_host_label_for_tofu(updated_rec, pk))
                .collect();
            warn!(
                pen = %updated_rec.pen_slug,
                share_slug = %scope_key,
                competing_hosts = %candidates.join(", "),
                "refusing automatic TOFU pin for share '{}' advertised by multiple hosts ({}); pen owner must resolve with `hogman share assign {} --device <host> --pen {}`",
                scope_key,
                candidates.join(", "),
                scope_key,
                updated_rec.pen_slug
            );
        }
    }

    Ok(())
}

/// Explicitly confirms/transfers an anti-hijack share host pin (`#4395`).
pub fn update_share_host_pin(
    store: &mut ClientStore,
    group_id: &GroupId,
    scope_key: &str,
    new_host_pubkey: Ed25519PublicKey,
) -> anyhow::Result<()> {
    new_host_pubkey.validate()?;
    store.mutate_pen_atomic(group_id, |rec| {
        rec.pinned_share_hosts
            .insert(scope_key.to_owned(), new_host_pubkey);
        rec.orphaned_share_slugs.remove(scope_key);
        Ok(())
    })?;
    Ok(())
}

/// Lists all effective routable shares in `pen_or_target`, applying
/// [`resolve_effective_pen_shares`] against verified Layer-0 state.
pub fn list_effective_shares(
    store: &mut ClientStore,
    pen_or_target: &str,
) -> anyhow::Result<Vec<ResolvedShareRoute>> {
    let rec = resolve_pen(store, pen_or_target)?.clone();
    let Some(state) = store.load_pen_authority_log(&rec.group_id)? else {
        return Ok(Vec::new());
    };
    let now_unix = unix_now_secs();
    Ok(resolve_effective_pen_shares(&state, &rec, now_unix))
}

/// Resolves a Direct-Only Game share by name, enforcing:
/// - verified `is_host_active` + active non-expired `CertGrant` + anti-hijack pin via
///   [`resolve_effective_pen_shares`]
/// - `kind == HostShareKind::Game`
/// - strict `game_proto` presence (never coerces)
/// - `default_port >= 1024` and not on the D-92 denylist when present.
pub fn resolve_game_share(
    store: &ClientStore,
    state: &AuthorityState,
    pen_target: &PenTarget,
    share_name: &str,
    now_unix: i64,
) -> anyhow::Result<ResolvedGameShare> {
    validate_share_slug(share_name)?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?;
    let routes = resolve_effective_pen_shares(state, rec, now_unix);
    let wanted_key = canonical_share_scope_key(share_name);
    let Some(route) = routes.into_iter().find(|r| r.scope_key == wanted_key) else {
        bail!(
            "game share '{share_name}' not found or not currently authorized in '{}'",
            pen_target.display_target()
        );
    };

    if route.kind != HostShareKind::Game {
        bail!(
            "share '{share_name}' in '{}' is a {} share, not a game share",
            pen_target.display_target(),
            route.kind.as_str()
        );
    }
    let game_proto = route.game_proto.ok_or_else(|| {
        anyhow::anyhow!(
            "game share '{share_name}' in '{}' is missing required game_proto",
            pen_target.display_target()
        )
    })?;
    if let Some(port) = route.default_port
        && (port < HOST_SHARES_MIN_GAME_PORT || is_denied_game_port(port))
    {
        bail!("game share '{share_name}' advertised forbidden default_port {port}");
    }

    Ok(ResolvedGameShare {
        fqdn: route.fqdn,
        share_slug: route.share_slug,
        host_pubkey: route.host_pubkey,
        game_proto,
        default_port: route.default_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        AddDeviceOp, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, GrantId, HostShareEntry, HostSharesPayload, HybridKemKeyPair, IssueCertGrantOp,
        RevokeDeviceOp, ShareDefinition, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_and_sign_host_shares, encrypt_directory, sign_acme_root_grant, sign_device_pop,
        sign_genesis_freshness_attestation, wrap_gmk,
    };
    use url::Url;

    struct ShareResolveFixture {
        group_id: GroupId,
        sk_owner: Ed25519SecretKey,
        pk_recovery: Ed25519PublicKey,
        ek_recovery: hogman_dag::HybridKemPublicKey,
        host_a_sk: Ed25519SecretKey,
        host_b_sk: Ed25519SecretKey,
        host_c_sk: Ed25519SecretKey,
        gmk: Gmk,
        state: AuthorityState,
        rec: PenClientRecord,
        now: i64,
    }

    impl ShareResolveFixture {
        fn setup() -> Self {
            let now = unix_now_secs();
            let sk_owner = Ed25519SecretKey::generate().unwrap();
            let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let host_a_sk = Ed25519SecretKey::generate().unwrap();
            let host_a_kem = HybridKemKeyPair::generate().unwrap();
            let host_a_ek = host_a_kem.public_key().unwrap();
            let gmk = Gmk::generate().unwrap();
            let dir = DirectorySnapshot {
                pen_name: "Test Pen".to_owned(),
                pen_slug: "testpen".to_owned(),
                ..Default::default()
            };
            let genesis = UnsignedLogEntry {
                protocol_version: hogman_dag::PROTOCOL_VERSION,
                group_id,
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
                    initial_device_pubkey: host_a_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: host_a_ek.clone(),
                    initial_device_pop: sign_device_pop(&host_a_sk, &group_id, &host_a_ek).unwrap(),
                    initial_device_is_host: true,
                    initial_device_wrap: wrap_gmk(
                        &gmk,
                        &host_a_ek,
                        &group_id,
                        1,
                        1,
                        &host_a_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(
                        &gmk,
                        &rb.ek_recovery,
                        &group_id,
                        1,
                        1,
                        &rb.pk_recovery,
                    )
                    .unwrap(),
                    key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                    directory: encrypt_directory(
                        &gmk,
                        &group_id,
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
                        group_id,
                        now - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let host_b_sk = Ed25519SecretKey::generate().unwrap();
            let host_c_sk = Ed25519SecretKey::generate().unwrap();
            for host_sk in [&host_b_sk, &host_c_sk] {
                let kem = HybridKemKeyPair::generate().unwrap();
                let ek = kem.public_key().unwrap();
                let add = UnsignedLogEntry {
                    protocol_version: hogman_dag::PROTOCOL_VERSION,
                    group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: 1,
                    recovery_epoch: 1,
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: Some(WrapAlg::X25519MlKem768),
                    op: LogOp::AddDevice(Box::new(AddDeviceOp {
                        device_pubkey: host_sk.public_key(),
                        device_key_alg: SigAlg::Ed25519,
                        device_ek: ek.clone(),
                        device_pop: sign_device_pop(host_sk, &group_id, &ek).unwrap(),
                        is_host: true,
                        device_wrap: wrap_gmk(&gmk, &ek, &group_id, 1, 1, &host_sk.public_key())
                            .unwrap(),
                    })),
                }
                .sign(&sk_owner)
                .unwrap();
                state.apply_entry(add, None).unwrap();
            }

            // Issue active 90-day CertGrants to Host A, Host B, and Host C.
            for host_sk in [&host_a_sk, &host_b_sk, &host_c_sk] {
                let grant_id = GrantId::generate().unwrap();
                let exp = now + 90 * 86_400;
                let grant = UnsignedLogEntry {
                    protocol_version: hogman_dag::PROTOCOL_VERSION,
                    group_id,
                    seq: state.head_seq() + 1,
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
                            &group_id,
                            1,
                            &grant_id,
                            &host_sk.public_key(),
                            exp,
                        ),
                    }),
                }
                .sign(&sk_owner)
                .unwrap();
                state.apply_entry(grant, None).unwrap();
            }

            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "testpen".to_owned(),
                "pens.example".to_owned(),
                host_c_sk.public_key(),
                sk_owner.public_key(),
                rb.pk_recovery,
                1,
                1,
                1,
                state.head_seq(),
                state.head_hash(),
                Url::parse("https://registry.example").unwrap(),
                Vec::new(),
                Some(dir),
            );

            Self {
                group_id,
                sk_owner,
                pk_recovery: rb.pk_recovery,
                ek_recovery: rb.ek_recovery,
                host_a_sk,
                host_b_sk,
                host_c_sk,
                gmk,
                state,
                rec,
                now,
            }
        }

        fn revoke_device(&mut self, target: Ed25519PublicKey) {
            let next_gmk = Gmk::generate().unwrap();
            let next_gmk_epoch = self.state.gmk_epoch() + 1;
            let next_seq = self.state.head_seq() + 1;
            let dir = self.rec.directory.clone().unwrap_or_default();
            let revoke = UnsignedLogEntry {
                protocol_version: hogman_dag::PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: next_seq,
                prev_hash: self.state.head_hash(),
                owner_epoch: self.state.owner_epoch(),
                recovery_epoch: self.state.recovery_epoch(),
                author: self.sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: target,
                    additional_device_pubkeys: BTreeSet::new(),
                    gmk_epoch: next_gmk_epoch,
                    key_commit: compute_key_commit(
                        &self.group_id,
                        self.state.owner_epoch(),
                        next_gmk_epoch,
                        &next_gmk,
                    ),
                    recovery_wrap: wrap_gmk(
                        &next_gmk,
                        &self.ek_recovery,
                        &self.group_id,
                        self.state.owner_epoch(),
                        next_gmk_epoch,
                        &self.pk_recovery,
                    )
                    .unwrap(),
                    directory: encrypt_directory(
                        &next_gmk,
                        &self.group_id,
                        self.state.owner_epoch(),
                        next_gmk_epoch,
                        next_seq,
                        &self.sk_owner.public_key(),
                        &dir,
                    )
                    .unwrap(),
                })),
            }
            .sign(&self.sk_owner)
            .unwrap();
            self.state.apply_entry(revoke, None).unwrap();
            self.gmk = next_gmk;
        }

        fn signed_host_share(
            &self,
            host_sk: &Ed25519SecretKey,
            slug: &str,
            seq: u64,
        ) -> SignedHostShares {
            encrypt_and_sign_host_shares(
                &self.gmk,
                host_sk,
                &HostSharesPayload {
                    group_id: self.group_id,
                    host_pubkey: host_sk.public_key(),
                    gmk_epoch: self.state.gmk_epoch(),
                    shares_seq: seq,
                    shares: vec![HostShareEntry {
                        slug: slug.to_owned(),
                        kind: HostShareKind::Web,
                        display_name: Some(slug.to_owned()),
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    }],
                },
            )
            .unwrap()
        }
    }

    #[test]
    fn revoked_host_pin_orphans_and_blocks_tofu_until_owner_directory_assigns() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();
        let host_c_pk = fx.host_c_sk.public_key();

        // Host A advertises `plex`, Host B advertises `wiki`.
        let sa = fx.signed_host_share(&fx.host_a_sk, "plex", 1);
        let sb = fx.signed_host_share(&fx.host_b_sk, "wiki", 1);
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![sa, sb],
            fx.now,
        )
        .unwrap();
        assert_eq!(fx.rec.pinned_share_hosts.get("plex"), Some(&host_a_pk));
        assert_eq!(fx.rec.pinned_share_hosts.get("wiki"), Some(&host_b_pk));
        assert!(fx.rec.orphaned_share_slugs.is_empty());

        // Revoke Host A (GMK rotates 1 -> 2); Host B now advertises BOTH `plex` and `wiki`.
        fx.revoke_device(host_a_pk);
        let sb_plex = fx.signed_host_share(&fx.host_b_sk, "plex", 1);
        let sc_wiki = fx.signed_host_share(&fx.host_c_sk, "wiki", 1);
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![sb_plex, sc_wiki],
            fx.now,
        )
        .unwrap();

        // `plex` MUST be orphaned and unpinned (NOT hijacked by Host B);
        // `wiki` pin to still-active Host B MUST survive GMK rotation (NOT hijacked by Host C)!
        assert!(fx.rec.orphaned_share_slugs.contains("plex"));
        assert!(!fx.rec.pinned_share_hosts.contains_key("plex"));
        assert_eq!(fx.rec.pinned_share_hosts.get("wiki"), Some(&host_b_pk));
        assert!(!fx.rec.orphaned_share_slugs.contains("wiki"));

        let routes = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        assert!(
            routes.iter().all(|r| r.share_slug != "plex"),
            "orphaned slug must remain unresolved even while Host B advertises it"
        );
        assert!(
            routes.iter().all(|r| r.share_slug != "wiki"),
            "Host C must not hijack Host B's still-pinned wiki after GMK rotation"
        );

        // Owner DirectorySnapshot assigns `plex` -> Host B; Host C also advertises `plex`.
        let label = ShareLabel::new("plex", "testpen").unwrap();
        fx.rec.directory.as_mut().unwrap().shares.insert(
            label.as_label(),
            ShareDefinition {
                share_slug: "plex".to_owned(),
                display_name: "Plex".to_owned(),
                host_pubkey: host_b_pk,
                grant_id: None,
            },
        );
        let sb_plex2 = fx.signed_host_share(&fx.host_b_sk, "plex", 2);
        let sc_plex = fx.signed_host_share(&fx.host_c_sk, "plex", 2);
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            2,
            &mut fx.rec,
            &fx.gmk,
            vec![sb_plex2, sc_plex],
            fx.now,
        )
        .unwrap();

        assert!(!fx.rec.orphaned_share_slugs.contains("plex"));
        assert_eq!(fx.rec.pinned_share_hosts.get("plex"), Some(&host_b_pk));
        let routes_after = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        let plex_route = routes_after
            .iter()
            .find(|r| r.share_slug == "plex")
            .expect("Owner-assigned plex must resolve to Host B");
        assert_eq!(plex_route.host_pubkey, host_b_pk);
        assert!(plex_route.from_owner_directory);
        assert_ne!(plex_route.host_pubkey, host_c_pk);
    }

    #[test]
    fn pr3_stream_services_require_only_is_host_zero_cert_grant_and_isolate_from_pen_shares_rt4() {
        use hogman_dag::{MemberProfile, SetDeviceHostOp};

        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();

        // Add Host D with `is_host = true` and ZERO `CertGrant`!
        let host_d_sk = Ed25519SecretKey::generate().unwrap();
        let host_d_pk = host_d_sk.public_key();
        let host_d_kem = HybridKemKeyPair::generate().unwrap();
        let host_d_ek = host_d_kem.public_key().unwrap();
        let add_d = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: host_d_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: host_d_ek.clone(),
                device_pop: sign_device_pop(&host_d_sk, &fx.group_id, &host_d_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(
                    &fx.gmk,
                    &host_d_ek,
                    &fx.group_id,
                    1,
                    1,
                    &host_d_pk,
                )
                .unwrap(),
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(add_d, None).unwrap();
        assert!(fx.state.is_host_active(&host_d_pk));
        assert!(
            active_cert_grant_expiry_for_scope(&fx.state, &host_d_pk, fx.now).is_none(),
            "Host D intentionally has ZERO CertGrant"
        );

        let dir = fx.rec.directory.as_mut().unwrap();
        dir.members.insert(
            host_a_pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "box-a".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            host_d_pk,
            MemberProfile {
                handle: "dave".to_owned(),
                device_name: "stream-only".to_owned(),
                member_id: None,
            },
        );

        // Host A (has CertGrant) advertises Web `app` + Stream `tickets`;
        // Host D (ZERO CertGrant) ALSO advertises Stream `tickets` (same slug!) + Stream `metrics`.
        let signed_a = encrypt_and_sign_host_shares(
            &fx.gmk,
            &fx.host_a_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_a_pk,
                gmk_epoch: fx.state.gmk_epoch(),
                shares_seq: 1,
                shares: vec![
                    HostShareEntry {
                        slug: "app".to_owned(),
                        kind: HostShareKind::Web,
                        display_name: Some("App".to_owned()),
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    },
                    HostShareEntry {
                        slug: "tickets".to_owned(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: true,
                        stream_allow_relay: false,
                    },
                ],
            },
        )
        .unwrap();
        let signed_d = encrypt_and_sign_host_shares(
            &fx.gmk,
            &host_d_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_d_pk,
                gmk_epoch: fx.state.gmk_epoch(),
                shares_seq: 1,
                shares: vec![
                    HostShareEntry {
                        slug: "metrics".to_owned(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: true,
                    },
                    HostShareEntry {
                        slug: "tickets".to_owned(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    },
                ],
            },
        )
        .unwrap();

        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![signed_a, signed_d],
            fx.now,
        )
        .unwrap();

        // RT-4: `pinned_share_hosts` and `resolve_effective_pen_shares` MUST contain ONLY Web `app`,
        // NEVER Stream `tickets` or `metrics`!
        assert_eq!(fx.rec.pinned_share_hosts.get("app"), Some(&host_a_pk));
        assert!(
            !fx.rec.pinned_share_hosts.contains_key("tickets"),
            "Stream slug must NEVER enter pinned_share_hosts"
        );
        assert!(
            !fx.rec.pinned_share_hosts.contains_key("metrics"),
            "Stream slug must NEVER enter pinned_share_hosts"
        );
        let pen_routes = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        assert_eq!(pen_routes.len(), 1);
        assert_eq!(pen_routes[0].share_slug, "app");
        assert_eq!(pen_routes[0].kind, HostShareKind::Web);

        // LivePenRouteTable MUST also stay strictly Web|Folder|Game (never route Stream)!
        let live_rt = crate::daemon::LivePenRouteTable::from_verified_state(
            &fx.state,
            &fx.rec,
            std::collections::HashMap::new(),
            fx.now,
        );
        let tickets_label = ShareLabel::new("tickets", "testpen").unwrap();
        assert!(
            live_rt.resolve_at(&tickets_label, fx.now).is_none(),
            "LivePenRouteTable must NEVER resolve Stream slug"
        );
        let app_label = ShareLabel::new("app", "testpen").unwrap();
        assert!(live_rt.resolve_at(&app_label, fx.now).is_some());

        // `resolve_effective_stream_services` returns BOTH Host A & Host D (zero CertGrant!)
        // deterministically sorted by `(slug, host_peer_id)`.
        let streams = resolve_effective_stream_services(&fx.state, &fx.rec);
        assert_eq!(streams.len(), 3);
        assert_eq!(streams[0].slug, "metrics");
        assert_eq!(streams[0].host_peer_id, host_d_pk);
        assert_eq!(streams[0].host_handle.as_deref(), Some("dave"));
        assert_eq!(streams[0].host_device_name.as_deref(), Some("stream-only"));
        assert!(!streams[0].http_identity);
        assert!(streams[0].allow_relay);
        assert!(!streams[0].local_owned);

        let ticket_hosts: Vec<Ed25519PublicKey> = streams
            .iter()
            .filter(|s| s.slug == "tickets")
            .map(|s| s.host_peer_id)
            .collect();
        let mut expected_ticket_hosts = vec![host_a_pk, host_d_pk];
        expected_ticket_hosts.sort();
        assert_eq!(ticket_hosts, expected_ticket_hosts);

        // Demoting Host D (`SetDeviceHost(false)`) immediately excludes Host D's streams
        // without needing GMK rotation or touching Host A!
        let disable_d = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: host_d_pk,
                is_host: false,
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(disable_d, None).unwrap();
        let after_demote = resolve_effective_stream_services(&fx.state, &fx.rec);
        assert_eq!(after_demote.len(), 1);
        assert_eq!(after_demote[0].slug, "tickets");
        assert_eq!(after_demote[0].host_peer_id, host_a_pk);

        // Revoking Host A rotates GMK epoch (1 -> 2) -> stale epoch-1 cached_host_shares fail closed!
        let _ = host_b_pk;
        fx.revoke_device(host_a_pk);
        assert!(
            resolve_effective_stream_services(&fx.state, &fx.rec).is_empty(),
            "revoked host and stale gmk_epoch must return empty stream services"
        );
    }

    #[test]
    fn v0215_game_share_resolves_without_cert_grant_while_web_requires_grant() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();
        // Evaluate past the 90-day CertGrant expiry so neither host has ANY active CertGrant!
        let now_no_grant = fx.now + 100 * 86_400;

        fx.rec.cached_host_shares.insert(
            host_a_pk,
            vec![
                HostShareEntry {
                    slug: "minecraft".to_owned(),
                    display_name: Some("Minecraft".to_owned()),
                    kind: HostShareKind::Game,
                    game_proto: Some(hogman_dag::GameProtocol::Tcp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "blog".to_owned(),
                    display_name: Some("Blog".to_owned()),
                    kind: HostShareKind::Web,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
            ],
        );
        fx.rec.cached_host_shares.insert(
            host_b_pk,
            vec![HostShareEntry {
                slug: "valheim".to_owned(),
                display_name: Some("Valheim".to_owned()),
                kind: HostShareKind::Game,
                game_proto: Some(hogman_dag::GameProtocol::Udp),
                default_port: Some(2456),
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );
        let valheim_label = ShareLabel::new("valheim", "testpen").unwrap();
        fx.rec.directory.as_mut().unwrap().shares.insert(
            valheim_label.as_label(),
            ShareDefinition {
                share_slug: "valheim".to_owned(),
                display_name: "Valheim".to_owned(),
                host_pubkey: host_b_pk,
                grant_id: None,
            },
        );

        let routes = resolve_effective_pen_shares(&fx.state, &fx.rec, now_no_grant);
        assert_eq!(routes.len(), 2, "both Game shares must resolve with 0 active CertGrant");
        assert!(routes.iter().all(|r| r.kind == HostShareKind::Game));
        assert!(
            routes.iter().all(|r| r.grant_expires_at_unix == 0),
            "Game shares without active CertGrant report grant_expires_at_unix == 0"
        );
        assert!(
            !routes.iter().any(|r| r.share_slug == "blog"),
            "Web share without active CertGrant MUST stay filtered out"
        );

        // LivePenRouteTable (ALPN_WEB) refuses Game shares (grant_expires_at_unix == 0 <= now)!
        let live_rt = crate::daemon::LivePenRouteTable::from_verified_state(
            &fx.state,
            &fx.rec,
            std::collections::HashMap::new(),
            now_no_grant,
        );
        let mc_label = ShareLabel::new("minecraft", "testpen").unwrap();
        assert!(
            live_rt.resolve_at(&mc_label, now_no_grant).is_none(),
            "LivePenRouteTable must never route Game share over ALPN_WEB"
        );
    }

    #[test]
    fn v0215_multi_host_unpinned_share_slug_fails_closed_until_owner_assign() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();

        let plex_entry = HostShareEntry {
            slug: "plex".to_owned(),
            display_name: Some("Plex".to_owned()),
            kind: HostShareKind::Web,
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        let docs_entry = HostShareEntry {
            slug: "docs".to_owned(),
            display_name: Some("Docs".to_owned()),
            kind: HostShareKind::Folder,
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };

        // 1. Both Host A (lower seq) and Host B (higher seq) advertise unpinned "plex".
        //    Host A alone advertises "docs".
        fx.rec
            .cached_host_shares
            .insert(host_a_pk, vec![plex_entry.clone(), docs_entry.clone()]);
        fx.rec
            .cached_host_shares
            .insert(host_b_pk, vec![plex_entry.clone()]);

        // "plex" MUST fail closed (neither routed nor pinned), while single-advertiser "docs" routes!
        let routes = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].share_slug, "docs");
        assert_eq!(routes[0].host_pubkey, host_a_pk);

        let conflicts = detect_share_slug_conflicts(&fx.state, &fx.rec, fx.now);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].share_slug, "plex");
        assert_eq!(conflicts[0].pinned_host, None);
        assert!(!conflicts[0].orphaned);
        assert_eq!(conflicts[0].competing_hosts, vec![host_a_pk, host_b_pk]);

        // apply_fetched_host_shares_and_pins pins "docs" -> Host A, NEVER pins conflicted "plex"!
        let signed_a = encrypt_and_sign_host_shares(
            &fx.gmk,
            &fx.host_a_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_a_pk,
                gmk_epoch: 1,
                shares_seq: 1,
                shares: vec![docs_entry.clone(), plex_entry.clone()],
            },
        )
        .unwrap();
        let signed_b = encrypt_and_sign_host_shares(
            &fx.gmk,
            &fx.host_b_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_b_pk,
                gmk_epoch: 1,
                shares_seq: 1,
                shares: vec![plex_entry.clone()],
            },
        )
        .unwrap();
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![signed_a, signed_b],
            fx.now,
        )
        .unwrap();
        assert_eq!(
            fx.rec
                .pinned_share_hosts
                .get(&canonical_share_scope_key("docs")),
            Some(&host_a_pk)
        );
        assert!(
            !fx.rec
                .pinned_share_hosts
                .contains_key(&canonical_share_scope_key("plex")),
            "#6389 #2: multi-host unpinned collision MUST NOT TOFU-pin either host"
        );

        // 2. Host B now also starts shadowing already-pinned "docs" -> stays routed to Host A,
        //    and detect_share_slug_conflicts surfaces shadowing warning!
        fx.rec
            .cached_host_shares
            .get_mut(&host_b_pk)
            .unwrap()
            .push(docs_entry);
        let shadow_conflicts = detect_share_slug_conflicts(&fx.state, &fx.rec, fx.now);
        let docs_shadow = shadow_conflicts
            .iter()
            .find(|c| c.share_slug == "docs")
            .expect("docs shadowing conflict detected");
        assert_eq!(docs_shadow.pinned_host, Some(host_a_pk));
        assert_eq!(docs_shadow.competing_hosts, vec![host_b_pk]);

        // 3. Owner resolves "plex" via `dir.shares` assignment to Host B -> conflict clears and routes to Host B!
        let plex_label = ShareLabel::new("plex", "testpen").unwrap();
        fx.rec.directory.as_mut().unwrap().shares.insert(
            plex_label.as_label(),
            ShareDefinition {
                share_slug: "plex".to_owned(),
                display_name: "Plex".to_owned(),
                host_pubkey: host_b_pk,
                grant_id: None,
            },
        );
        let resolved_after = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        let plex_route = resolved_after
            .iter()
            .find(|r| r.share_slug == "plex")
            .expect("owner-assigned plex resolves");
        assert_eq!(plex_route.host_pubkey, host_b_pk);
        assert!(
            !detect_share_slug_conflicts(&fx.state, &fx.rec, fx.now)
                .iter()
                .any(|c| c.share_slug == "plex")
        );
    }

    #[test]
    fn v0215_host_has_active_https_shares_distinguishes_web_folder_vs_idle_game_stream() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        assert!(!host_has_active_https_shares(&fx.rec, None, &host_a_pk));

        // Only Game + Stream -> false!
        fx.rec.cached_host_shares.insert(
            host_a_pk,
            vec![
                HostShareEntry {
                    slug: "mcraft".to_owned(),
                    display_name: None,
                    kind: HostShareKind::Game,
                    game_proto: Some(hogman_dag::GameProtocol::Tcp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "rpc".to_owned(),
                    display_name: None,
                    kind: HostShareKind::Stream,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
            ],
        );
        assert!(
            !host_has_active_https_shares(&fx.rec, None, &host_a_pk),
            "Game and Stream shares alone must not trigger HTTPS CertGrant renewal"
        );

        // Adding a Folder share -> true!
        fx.rec
            .cached_host_shares
            .get_mut(&host_a_pk)
            .unwrap()
            .push(HostShareEntry {
                slug: "docs".to_owned(),
                display_name: None,
                kind: HostShareKind::Folder,
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            });
        assert!(host_has_active_https_shares(&fx.rec, None, &host_a_pk));
    }
}
