//! Unified fail-closed share routing (`resolve_effective_pen_shares`), anti-hijack host pinning
//! (`#4395`), effective share listing, and Direct-Only Game share resolution (`resolve_game_share`,
//! `#4417`, `#4420`).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::bail;
use serde::Serialize;
use tracing::warn;

use hogman_dag::names::{ShareLabel, validate_share_slug};
use hogman_dag::{
    AuthorityState, CertGrantScope, Ed25519PublicKey, GameProtocol, Gmk, GroupId,
    HOST_SHARES_MIN_GAME_PORT, HostShareKind, LogOp, SignedHostShares, SubPenId,
    verify_and_decrypt_host_shares,
};

use crate::state::{ClientStore, PenClientRecord, canonical_share_scope_key};

use super::resolve::{PenTarget, parse_pen_target, resolve_verified_subpen};
use super::share_target_validation::is_denied_game_port;
use super::{resolve_pen, unix_now_secs};

/// Single fail-closed resolved share route shared by `daemon/resolver.rs`,
/// `daemon/snapshots.rs`, share listing, and `resolve_game_share`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedShareRoute {
    pub scope_key: String,
    pub share_slug: String,
    pub subpen_slug: Option<String>,
    pub subpen_id: Option<SubPenId>,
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
    pub subpen_slug: Option<String>,
    pub subpen_id: Option<SubPenId>,
    pub host_pubkey: Ed25519PublicKey,
    pub game_proto: GameProtocol,
    pub default_port: Option<u16>,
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
/// `CertGrant`s held by `host_pk` covering `subpen_id` (`None` = Root-Pen, `Some` = Sub-Pen).
pub fn active_cert_grant_expiry_for_scope(
    state: &AuthorityState,
    host_pk: &Ed25519PublicKey,
    subpen_id: Option<SubPenId>,
    now_unix: i64,
) -> Option<i64> {
    if state.is_frozen() || !state.is_host_active(host_pk) {
        return None;
    }
    let mut best_expiry: Option<i64> = None;
    for grant in state.active_grants().values() {
        if grant.host_pubkey != *host_pk
            || grant.owner_epoch != state.owner_epoch()
            || grant.expires_at_unix <= now_unix
            || state.revoked_grants().contains(&grant.grant_id)
        {
            continue;
        }
        let scope_ok = match (subpen_id, &grant.scope) {
            (None, CertGrantScope::RootPen) => true,
            (
                Some(sp_id),
                CertGrantScope::SubPen {
                    subpen_id: g_sp,
                    dns_scope_commit,
                },
            ) => {
                *g_sp == sp_id
                    && state
                        .subpen_commits()
                        .get(&sp_id)
                        .is_some_and(|expected| expected.ct_eq(dns_scope_commit))
            }
            _ => false,
        };
        if scope_ok {
            best_expiry =
                Some(best_expiry.map_or(grant.expires_at_unix, |e| e.max(grant.expires_at_unix)));
        }
    }
    best_expiry
}

/// Computes all currently routable shares for a pen, enforcing ALL THREE fail-closed rules
/// identically for `daemon/resolver.rs`, `daemon/snapshots.rs`, share listing, and
/// `resolve_game_share`:
///
/// 1. `state.is_host_active(&host_pubkey)`
/// 2. Active non-expired, non-revoked Layer-0 `CertGrant` covering the share's exact scope
/// 3. Exact host ownership matching Owner `DirectorySnapshot` (always takes precedence) OR
///    anti-hijack pinned `SignedHostShares` host (NEVER routing to another host that merely
///    holds a valid cert for that slug!).
pub fn resolve_effective_pen_shares(
    state: &AuthorityState,
    rec: &PenClientRecord,
    now_unix: i64,
) -> Vec<ResolvedShareRoute> {
    if state.is_frozen() || rec.is_quarantined() {
        return Vec::new();
    }
    let dir = rec.directory.as_ref();
    let mut resolved: BTreeMap<String, ResolvedShareRoute> = BTreeMap::new();
    let mut owner_claimed_keys: BTreeSet<String> = BTreeSet::new();

    // Pass 1: Owner DirectorySnapshot entries ALWAYS take precedence (#4395).
    if let Some(d) = dir {
        for (share_key, def) in &d.shares {
            let (subpen_slug, verified_sp_id) = match def.subpen_id {
                Some(sp_id) => {
                    let Some(sp_prof) = d.subpens.get(&sp_id) else {
                        continue;
                    };
                    let Ok((resolved_id, _, _)) = resolve_verified_subpen(state, d, &sp_prof.slug)
                    else {
                        continue;
                    };
                    if resolved_id != sp_id {
                        continue;
                    }
                    (Some(sp_prof.slug.clone()), Some(sp_id))
                }
                None => (None, None),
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
            let scope_key = canonical_share_scope_key(subpen_slug.as_deref(), &def.share_slug);
            // Claim scope_key even if owner's host is currently ineligible so no other host can hijack it!
            owner_claimed_keys.insert(scope_key.clone());

            let Some(grant_expires_at_unix) = active_cert_grant_expiry_for_scope(
                state,
                &def.host_pubkey,
                verified_sp_id,
                now_unix,
            ) else {
                continue;
            };

            // Optional metadata enrichment strictly from the SAME owning host's SignedHostShares.
            let matching_host_entry =
                rec.cached_host_shares
                    .get(&def.host_pubkey)
                    .and_then(|entries| {
                        entries.iter().find(|e| {
                            e.slug == def.share_slug
                                && e.subpen_slug == subpen_slug
                                && e.validate().is_ok()
                        })
                    });
            let (kind, game_proto, default_port, has_verified_host_metadata) =
                match matching_host_entry {
                    Some(e) => (e.kind, e.game_proto, e.default_port, true),
                    None => (HostShareKind::Web, None, None, false),
                };

            resolved.insert(
                scope_key.clone(),
                ResolvedShareRoute {
                    scope_key,
                    share_slug: def.share_slug.clone(),
                    subpen_slug,
                    subpen_id: verified_sp_id,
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

    // Build deterministic winner map for any unpinned scope_key advertised in cached_host_shares.
    // Only hosts that ALSO hold an active non-expired Layer-0 CertGrant for the exact scope are
    // eligible to win an unpinned slot (prevents unauthorized lower-seq servers from squatting!).
    let mut unpinned_advertisers: BTreeMap<String, Vec<Ed25519PublicKey>> = BTreeMap::new();
    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.validate().is_err() {
                continue;
            }
            let scope_key = canonical_share_scope_key(entry.subpen_slug.as_deref(), &entry.slug);
            if owner_claimed_keys.contains(&scope_key)
                || rec.pinned_share_hosts.contains_key(&scope_key)
            {
                continue;
            }
            let verified_sp_id = match &entry.subpen_slug {
                Some(sp_slug) => {
                    let Some(d) = dir else { continue };
                    let Ok((sp_id, _, _)) = resolve_verified_subpen(state, d, sp_slug) else {
                        continue;
                    };
                    Some(sp_id)
                }
                None => None,
            };
            if active_cert_grant_expiry_for_scope(state, &host_pk, verified_sp_id, now_unix)
                .is_none()
            {
                continue;
            }
            unpinned_advertisers
                .entry(scope_key)
                .or_default()
                .push(host_pk);
        }
    }
    let mut unpinned_winner: BTreeMap<String, Ed25519PublicKey> = BTreeMap::new();
    for (scope_key, mut hosts) in unpinned_advertisers {
        hosts.sort_by_key(|pk| (host_add_seq(state, pk), *pk));
        if let Some(&winner) = hosts.first() {
            unpinned_winner.insert(scope_key, winner);
        }
    }

    // Pass 2: Verified decrypted SignedHostShares enforcing anti-hijack host pinning (#4395).
    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.validate().is_err() {
                continue;
            }
            let scope_key = canonical_share_scope_key(entry.subpen_slug.as_deref(), &entry.slug);
            if owner_claimed_keys.contains(&scope_key) {
                continue;
            }

            // Anti-hijack pin check: if pinned to another host, NEVER route here (even if pinned
            // host dropped the slug and this host holds a valid cert!).
            if let Some(&pinned_pk) = rec.pinned_share_hosts.get(&scope_key) {
                if pinned_pk != host_pk {
                    continue;
                }
            } else if unpinned_winner.get(&scope_key) != Some(&host_pk) {
                continue;
            }

            let verified_sp_id = match &entry.subpen_slug {
                Some(sp_slug) => {
                    let Some(d) = dir else { continue };
                    let Ok((sp_id, _, _)) = resolve_verified_subpen(state, d, sp_slug) else {
                        continue;
                    };
                    Some(sp_id)
                }
                None => None,
            };

            let Some(grant_expires_at_unix) =
                active_cert_grant_expiry_for_scope(state, &host_pk, verified_sp_id, now_unix)
            else {
                continue;
            };

            let Ok(label) =
                ShareLabel::new(&entry.slug, entry.subpen_slug.as_deref(), &rec.pen_slug)
            else {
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
                    subpen_slug: entry.subpen_slug.clone(),
                    subpen_id: verified_sp_id,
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

    // Update anti-hijack share pins (#4395):
    // 1. Owner DirectorySnapshot share entries ALWAYS take precedence and update the pin.
    if let Some(ref dir) = updated_rec.directory {
        for (share_key, def) in &dir.shares {
            let subpen_slug = match def.subpen_id {
                Some(sp_id) => {
                    let Some(sp_prof) = dir.subpens.get(&sp_id) else {
                        continue;
                    };
                    if resolve_verified_subpen(state, dir, &sp_prof.slug)
                        .is_ok_and(|(id, _, _)| id == sp_id)
                    {
                        Some(sp_prof.slug.as_str())
                    } else {
                        continue;
                    }
                }
                None => None,
            };
            let Ok(label) = ShareLabel::new(&def.share_slug, subpen_slug, &updated_rec.pen_slug)
            else {
                continue;
            };
            if share_key.as_str() != label.as_label().as_str() {
                continue;
            }
            let scope_key = canonical_share_scope_key(subpen_slug, &def.share_slug);
            updated_rec
                .pinned_share_hosts
                .insert(scope_key, def.host_pubkey);
        }
    }

    // 2. For unpinned shares discovered from SignedHostShares, pin to the authorized active host
    //    (holding an active non-expired Layer-0 CertGrant for the exact scope) with lowest
    //    Layer-0 AddDevice seq. NEVER transfer an existing pin when a host drops a slug or
    //    loses its grant!
    let dir_ref = updated_rec.directory.as_ref();
    let mut unpinned_advertisers: BTreeMap<String, Vec<Ed25519PublicKey>> = BTreeMap::new();
    for (&host_pk, entries) in &updated_rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if entry.validate().is_err() {
                continue;
            }
            let scope_key = canonical_share_scope_key(entry.subpen_slug.as_deref(), &entry.slug);
            if updated_rec.pinned_share_hosts.contains_key(&scope_key) {
                continue;
            }
            let verified_sp_id = match &entry.subpen_slug {
                Some(sp_slug) => {
                    let Some(d) = dir_ref else { continue };
                    let Ok((sp_id, _, _)) = resolve_verified_subpen(state, d, sp_slug) else {
                        continue;
                    };
                    Some(sp_id)
                }
                None => None,
            };
            if active_cert_grant_expiry_for_scope(state, &host_pk, verified_sp_id, now_unix)
                .is_none()
            {
                continue;
            }
            unpinned_advertisers
                .entry(scope_key)
                .or_default()
                .push(host_pk);
        }
    }
    for (scope_key, mut hosts) in unpinned_advertisers {
        hosts.sort_by_key(|pk| (host_add_seq(state, pk), *pk));
        if let Some(&winner) = hosts.first() {
            updated_rec.pinned_share_hosts.insert(scope_key, winner);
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
        Ok(())
    })?;
    Ok(())
}

/// Lists all effective routable shares in `pen_or_target` (optionally filtered to a Sub-Pen),
/// applying [`resolve_effective_pen_shares`] against verified Layer-0 state.
pub fn list_effective_shares(
    store: &mut ClientStore,
    pen_or_target: &str,
) -> anyhow::Result<Vec<ResolvedShareRoute>> {
    let (pen_query, subpen_filter) = if pen_or_target.contains('/') {
        let target = parse_pen_target(pen_or_target)?;
        (target.pen_slug, target.subpen_slug)
    } else {
        (pen_or_target.to_owned(), None)
    };
    let rec = resolve_pen(store, &pen_query)?.clone();
    let Some(state) = store.load_pen_authority_log(&rec.group_id)? else {
        return Ok(Vec::new());
    };
    let now_unix = unix_now_secs();
    let mut routes = resolve_effective_pen_shares(&state, &rec, now_unix);
    if let Some(ref sp) = subpen_filter {
        routes.retain(|r| r.subpen_slug.as_deref() == Some(sp.as_str()));
    }
    Ok(routes)
}

/// Resolves a Direct-Only Game share by name (`#4417`, `#4420`), enforcing:
/// - verified `is_host_active` + active non-expired `CertGrant` + anti-hijack pin via
///   [`resolve_effective_pen_shares`]
/// - local client Sub-Pen membership when targeting `<pen>/<subpen>`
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
    let wanted_key = canonical_share_scope_key(pen_target.subpen_slug.as_deref(), share_name);
    let Some(route) = routes.into_iter().find(|r| r.scope_key == wanted_key) else {
        bail!(
            "game share '{share_name}' not found or not currently authorized in '{}'",
            pen_target.display_target()
        );
    };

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
            bail!(
                "this device is not a member of Sub-Pen '{}' for game share '{share_name}'",
                pen_target.subpen_slug.as_deref().unwrap_or("")
            );
        }
    }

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
        subpen_slug: route.subpen_slug,
        subpen_id: route.subpen_id,
        host_pubkey: route.host_pubkey,
        game_proto,
        default_port: route.default_port,
    })
}
