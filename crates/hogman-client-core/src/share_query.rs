//! Pure read-only share & connect-service resolution queries shared across `api.sock`,
//! `daemon/resolver.rs`, `daemon/snapshots.rs`, and `hogman-client-ops`.
//!
//! Strictly hot-only: depends only on `hogman-dag`, `hogman-net`, and `PenClientRecord`
//! (zero cold owner-key custody, zero network I/O, zero server/hostd dependencies).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use tracing::warn;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, GameProtocol, GroupId, HOST_SHARES_MIN_GAME_PORT,
    HostShareKind, LogOp,
};
use hogman_net::target_validation::is_denied_game_port;

use crate::state::{PenClientRecord, canonical_share_scope_key};

/// Formats the first 8 uppercase hex characters of a device public key as `XXXX-XXXX` for
/// compact multi-device picker disambiguation (`#4673`, `#4675`).
pub fn format_short_device_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

/// Default local `0600` `shares.json` path for a pen on this host.
pub fn default_shares_file_path(state_dir: &Path, group_id: &GroupId) -> PathBuf {
    state_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("shares.json")
}

/// Single fail-closed resolved HTTPS (`Web` / `Folder`) share route shared by
/// `daemon/resolver.rs`, `daemon/snapshots.rs`, `api.sock`, and `hogman share list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedShareRoute {
    pub scope_key: String,
    pub share_slug: String,
    pub fqdn: String,
    pub url: String,
    pub display_name: String,
    pub kind: HostShareKind,
    pub host_pubkey: Ed25519PublicKey,
    pub grant_expires_at_unix: i64,
    pub from_owner_directory: bool,
    pub has_verified_host_metadata: bool,
}

/// Transport ALPN selected for a unified `hogman connect` service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectAlpn {
    /// TCP / HTTP-identity tunnel over `ALPN_STREAM` (`hogman-stream/1`).
    Stream,
    /// Direct-Only UDP / TCP+UDP tunnel over `ALPN_GAME` (`hogman-game/1`).
    Game,
}

/// Verified unified `hogman connect` service discovered from an active host's GMK-encrypted
/// [`hogman_dag::SignedHostShares`] (`HostShareKind::Stream` for TCP or `HostShareKind::Game`
/// for UDP / TCP+UDP).
///
/// Strictly separated from [`ResolvedShareRoute`]: requires ONLY active Layer-0
/// `state.is_host_active(&host_peer_id)` + verified `SignedHostShares` at the current `gmk_epoch`
/// (ZERO `CertGrant` requirement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedConnectService {
    pub slug: String,
    pub host_peer_id: Ed25519PublicKey,
    pub host_handle: Option<String>,
    pub host_device_name: Option<String>,
    pub proto: GameProtocol,
    pub alpn: ConnectAlpn,
    /// `<slug>--<pen_slug>.<pen_apex>` used in `GameBindPreamble` when `alpn == ConnectAlpn::Game`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_fqdn: Option<String>,
    /// Validated advisory local bind port (`>= 1024`, non-D-92), when advertised by host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,
    /// Auto-detected HTTP/1.1 identity-header proxy framing (`HostShareKind::Stream` CBOR key `6`).
    pub http_identity: bool,
    /// `true` when listener forbids relay fallback (`ALPN_GAME` is always `true`; `ALPN_STREAM`
    /// is `!stream_allow_relay`).
    pub direct_only: bool,
    pub local_owned: bool,
}

/// Verified `ALPN_STREAM` TCP service entry (filtered view of [`ResolvedConnectService`] used by
/// `api.sock` / `dial.sock`).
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

/// Formats a compact human-readable host label (`@handle/device [XXXX-XXXX]` or `[XXXX-XXXX]`)
/// for TOFU share/listener pin diagnostics and logs.
pub fn format_host_label_for_tofu(rec: &PenClientRecord, host_pk: &Ed25519PublicKey) -> String {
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
            if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder)
                || entry.validate().is_err()
            {
                continue;
            }
            if active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).is_none() {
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

/// Computes all currently routable HTTPS (`Web` / `Folder`) shares for a pen, enforcing ALL THREE
/// fail-closed rules identically for `daemon/resolver.rs`, `daemon/snapshots.rs`, `api.sock`,
/// and `share list`:
///
/// 1. `state.is_host_active(&host_pubkey)`
/// 2. Active non-expired, non-revoked Layer-0 `CertGrant`
/// 3. Exact host ownership matching Owner `DirectorySnapshot` (always takes precedence) OR
///    anti-hijack pinned `SignedHostShares` host (NEVER routing to another host that merely
///    holds a valid cert for that slug, failing closed on multi-host unpinned slug collisions
///    per `#6389` #2, and strictly excluding `HostShareKind::Stream` and `HostShareKind::Game`
///    which belong exclusively to the `hogman connect` plane).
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

            // Optional metadata enrichment strictly from the SAME owning host's SignedHostShares.
            // If the owning host explicitly classifies this slug as Game or Stream, exclude it
            // from the browser HTTPS share plane.
            let matching_host_entry = rec
                .cached_host_shares
                .get(&def.host_pubkey)
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|e| e.slug == def.share_slug && e.validate().is_ok())
                });
            let (kind, has_verified_host_metadata) = match matching_host_entry {
                Some(e) if matches!(e.kind, HostShareKind::Web | HostShareKind::Folder) => {
                    (e.kind, true)
                }
                Some(_) => continue,
                None => (HostShareKind::Web, false),
            };

            let Some(grant_expires_at_unix) =
                active_cert_grant_expiry_for_scope(state, &def.host_pubkey, now_unix)
            else {
                continue;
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
            if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder)
                || entry.validate().is_err()
            {
                continue;
            }
            let scope_key = canonical_share_scope_key(&entry.slug);
            if owner_claimed_keys.contains(&scope_key)
                || rec.pinned_share_hosts.contains_key(&scope_key)
                || rec.orphaned_share_slugs.contains(&scope_key)
            {
                continue;
            }
            if active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).is_none() {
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
    // Strictly skips `HostShareKind::Stream` and `HostShareKind::Game` so listeners NEVER enter
    // `LivePenRouteTable`, `BlindConnectProxy`, `NativeHostSnapshot`, or `api.sock` `shares[]`.
    for (&host_pk, entries) in &rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder)
                || entry.validate().is_err()
            {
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

            let Some(grant_expires_at_unix) =
                active_cert_grant_expiry_for_scope(state, &host_pk, now_unix)
            else {
                continue;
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

/// Resolves ALL advertised `hogman connect` services (`HostShareKind::Stream` for TCP and
/// `HostShareKind::Game` for UDP / TCP+UDP) for a pen, strictly separate from
/// [`resolve_effective_pen_shares`]:
///
/// 1. Pen must be active (not frozen, pending delete, or quarantined).
/// 2. Advertising host must be active in verified Layer-0 (`state.is_host_active(&host_pk)`).
/// 3. Host's `SignedHostShares` pin must match the current `state.gmk_epoch()` (zero stale-epoch
///    entries survive GMK rotation).
/// 4. **ZERO `CertGrant` requirement** (fixes the v0.2.14 `Game` `CertGrant` filter bug).
/// 5. Validated `default_port` (`>= 1024 && !is_denied_game_port(p)`), exact `game_proto` on
///    `Game` entries, and deterministic sorting by `(slug, host_peer_id)`.
pub fn resolve_effective_connect_services(
    state: &AuthorityState,
    rec: &PenClientRecord,
) -> Vec<ResolvedConnectService> {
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
    let mut resolved: BTreeMap<(String, Ed25519PublicKey), ResolvedConnectService> = BTreeMap::new();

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
            if entry.validate().is_err() {
                continue;
            }
            let valid_default_port = entry
                .default_port
                .filter(|&p| p >= HOST_SHARES_MIN_GAME_PORT && !is_denied_game_port(p));
            let svc = match entry.kind {
                HostShareKind::Stream => ResolvedConnectService {
                    slug: entry.slug.clone(),
                    host_peer_id: host_pk,
                    host_handle: host_handle.clone(),
                    host_device_name: host_device_name.clone(),
                    proto: GameProtocol::Tcp,
                    alpn: ConnectAlpn::Stream,
                    game_fqdn: None,
                    default_port: valid_default_port,
                    http_identity: entry.stream_http_identity,
                    direct_only: !entry.stream_allow_relay,
                    local_owned,
                },
                HostShareKind::Game => {
                    let Some(proto) = entry.game_proto else {
                        continue;
                    };
                    let Ok(label) = ShareLabel::new(&entry.slug, &rec.pen_slug) else {
                        continue;
                    };
                    let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
                        continue;
                    };
                    ResolvedConnectService {
                        slug: entry.slug.clone(),
                        host_peer_id: host_pk,
                        host_handle: host_handle.clone(),
                        host_device_name: host_device_name.clone(),
                        proto,
                        alpn: ConnectAlpn::Game,
                        game_fqdn: Some(fqdn),
                        default_port: valid_default_port,
                        http_identity: false,
                        direct_only: true,
                        local_owned,
                    }
                }
                HostShareKind::Web | HostShareKind::Folder => continue,
            };
            resolved.insert((entry.slug.clone(), host_pk), svc);
        }
    }

    resolved.into_values().collect()
}

/// Resolves all advertised TCP `ALPN_STREAM` services (`HostShareKind::Stream = 4`) for a pen
/// (used by `api.sock` / `dial.sock`).
pub fn resolve_effective_stream_services(
    state: &AuthorityState,
    rec: &PenClientRecord,
) -> Vec<ResolvedStreamService> {
    resolve_effective_connect_services(state, rec)
        .into_iter()
        .filter(|s| s.alpn == ConnectAlpn::Stream)
        .map(|s| ResolvedStreamService {
            slug: s.slug,
            host_peer_id: s.host_peer_id,
            host_handle: s.host_handle,
            host_device_name: s.host_device_name,
            http_identity: s.http_identity,
            allow_relay: !s.direct_only,
            local_owned: s.local_owned,
        })
        .collect()
}
