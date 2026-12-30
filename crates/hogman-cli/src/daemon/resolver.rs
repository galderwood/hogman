//! Dynamic per-pen share-to-host route table, [`ShareHostResolver`] implementation,
//! fail-closed Layer-0 `is_host_active` + active `CertGrant` + anti-hijack host pinning
//! (`C4`, `#4371`, `#4375`, `#4395`), and verified Layer-0 peer gossip extraction for
//! outgoing `ALPN_WEB` streams.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{AuthorityState, CanonicalCbor, Ed25519PublicKey};
use hogman_net::preamble::{MAX_PREAMBLE_GOSSIP_ENTRY_BYTES, MAX_PREAMBLE_TOTAL_BYTES};
use hogman_net::transport::PeerEndpointAddr;

use crate::blind_proxy::{GossipProvider, ShareHostResolver};
use crate::ops::{self, ResolvedConnectService, ResolvedShareRoute};
use crate::state::{PenClientRecord, canonical_share_scope_key};

/// Maximum number of recent verified Layer-0 entry CBOR frames carried as peer gossip
/// in each outgoing `ALPN_WEB` [`hogman_net::preamble::WebStreamPreamble`].
pub const MAX_DAEMON_GOSSIP_ENTRIES: usize = 8;

/// Conservative cumulative byte cap for outgoing gossip frames so the total
/// `WebStreamPreamble` always stays well below [`MAX_PREAMBLE_TOTAL_BYTES`].
const MAX_DAEMON_GOSSIP_TOTAL_BYTES: usize = MAX_PREAMBLE_TOTAL_BYTES / 2;

/// Cryptographically verified Layer-0 routing & authorization sets extracted strictly
/// from a verified local [`AuthorityState`] (NEVER from registry or directory claims).
#[derive(Debug, Clone, Default)]
pub struct VerifiedAuthorityRoutes {
    pub active_members: HashSet<Ed25519PublicKey>,
    pub active_hosts: HashSet<Ed25519PublicKey>,
    pub recent_gossip_cbor: Vec<Vec<u8>>,
    pub owner_epoch: u64,
}

impl VerifiedAuthorityRoutes {
    /// Extracts active members, active servers (`is_host_active`), recent Layer-0 gossip
    /// frames, and the current `owner_epoch` strictly from a verified [`AuthorityState`].
    ///
    /// Returns empty authorization sets when the pen is frozen due to active-epoch
    /// equivocation or pending deletion. Active members strictly exclude revoked keys and
    /// devices below `state.min_sig_alg()`.
    pub fn from_authority_state(state: &AuthorityState) -> Self {
        let owner_epoch = state.owner_epoch();
        if state.is_frozen() || state.is_pending_delete() {
            return Self {
                owner_epoch,
                ..Self::default()
            };
        }
        let min_sig_alg = state.min_sig_alg();
        let active_members: HashSet<Ed25519PublicKey> = state
            .active_devices()
            .iter()
            .filter(|(pk, rec)| !state.revoked_pubkeys().contains(*pk) && rec.key_alg >= min_sig_alg)
            .map(|(pk, _)| *pk)
            .collect();
        let active_hosts = active_members
            .iter()
            .copied()
            .filter(|pk| state.is_host_active(pk))
            .collect();
        let recent_gossip_cbor = extract_recent_gossip_cbor(state, MAX_DAEMON_GOSSIP_ENTRIES);
        Self {
            active_members,
            active_hosts,
            recent_gossip_cbor,
            owner_epoch,
        }
    }
}

/// Mutable in-memory routing snapshot for a single active pen powered by
/// [`ops::resolve_effective_pen_shares`] and [`ops::resolve_effective_connect_services`].
#[derive(Debug, Clone, Default)]
pub struct LivePenRouteTable {
    /// Fail-closed resolved Web/Folder shares keyed by canonical share scope key (`<slug>`).
    pub resolved_shares: HashMap<String, ResolvedShareRoute>,
    /// Fail-closed resolved `ALPN_STREAM` and `ALPN_GAME` listener services (verified Layer-0
    /// `is_host_active` + current `gmk_epoch`, zero `CertGrant` required).
    pub resolved_connect_services: Vec<ResolvedConnectService>,
    /// Client-side TOFU host pins (`slug -> host_pubkey`) for `hogman connect` / `connects.json`.
    pub pinned_stream_hosts: BTreeMap<String, Ed25519PublicKey>,
    /// Listener slugs whose pinned host was revoked/demoted and must not silently re-pin.
    pub orphaned_stream_slugs: BTreeSet<String>,
    pub allowed_relay_urls: Vec<Url>,
    pub recent_gossip_cbor: Vec<Vec<u8>>,
    pub direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
    /// Verified Layer-0 active member device public keys (`!frozen && !pending_delete && !revoked && key_alg >= min_sig_alg`).
    pub active_members: HashSet<Ed25519PublicKey>,
    /// Verified Layer-0 active server (`is_host_active`) public keys.
    pub active_hosts: HashSet<Ed25519PublicKey>,
    /// Verified Layer-0 `owner_epoch` (`0` when uninitialized/cleared).
    pub owner_epoch: u64,
}

impl LivePenRouteTable {
    /// Creates a new [`LivePenRouteTable`] from pre-resolved fail-closed share routes and
    /// verified Layer-0 authority sets.
    pub fn new(
        resolved_shares: Vec<ResolvedShareRoute>,
        allowed_relay_urls: Vec<Url>,
        authority: VerifiedAuthorityRoutes,
        direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
    ) -> Self {
        let map = resolved_shares
            .into_iter()
            .map(|r| (r.scope_key.clone(), r))
            .collect();
        Self {
            resolved_shares: map,
            resolved_connect_services: Vec::new(),
            pinned_stream_hosts: BTreeMap::new(),
            orphaned_stream_slugs: BTreeSet::new(),
            allowed_relay_urls,
            recent_gossip_cbor: authority.recent_gossip_cbor,
            direct_addrs,
            active_members: authority.active_members,
            active_hosts: authority.active_hosts,
            owner_epoch: authority.owner_epoch,
        }
    }

    /// Builds a [`LivePenRouteTable`] directly from a verified [`AuthorityState`] and
    /// [`PenClientRecord`] via [`ops::resolve_effective_pen_shares`] and
    /// [`ops::resolve_effective_connect_services`].
    pub fn from_verified_state(
        state: &AuthorityState,
        rec: &PenClientRecord,
        direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
        now_unix: i64,
    ) -> Self {
        let authority = VerifiedAuthorityRoutes::from_authority_state(state);
        let shares = ops::resolve_effective_pen_shares(state, rec, now_unix);
        let mut table = Self::new(
            shares,
            rec.allowed_relay_urls.clone(),
            authority,
            direct_addrs,
        );
        table.update_connect_services(
            ops::resolve_effective_connect_services(state, rec),
            rec.pinned_stream_hosts.clone(),
            rec.orphaned_stream_slugs.clone(),
        );
        table
    }

    /// Updates resolved connect services and TOFU host pin state atomically.
    pub fn update_connect_services(
        &mut self,
        services: Vec<ResolvedConnectService>,
        pinned_stream_hosts: BTreeMap<String, Ed25519PublicKey>,
        orphaned_stream_slugs: BTreeSet<String>,
    ) {
        self.resolved_connect_services = services;
        self.pinned_stream_hosts = pinned_stream_hosts;
        self.orphaned_stream_slugs = orphaned_stream_slugs;
    }

    /// Updates resolved share routes, allowed relay URLs, and verified Layer-0 authority sets
    /// in place, preserving any configured direct address hints.
    pub fn update(
        &mut self,
        resolved_shares: Vec<ResolvedShareRoute>,
        allowed_relay_urls: Vec<Url>,
        authority: VerifiedAuthorityRoutes,
    ) {
        self.resolved_shares = resolved_shares
            .into_iter()
            .map(|r| (r.scope_key.clone(), r))
            .collect();
        self.allowed_relay_urls = allowed_relay_urls;
        self.recent_gossip_cbor = authority.recent_gossip_cbor;
        self.active_members = authority.active_members;
        self.active_hosts = authority.active_hosts;
        self.owner_epoch = authority.owner_epoch;
    }

    /// Refreshes this route table directly from verified [`AuthorityState`] + [`PenClientRecord`].
    pub fn update_from_verified_state(
        &mut self,
        state: &AuthorityState,
        rec: &PenClientRecord,
        now_unix: i64,
    ) {
        let authority = VerifiedAuthorityRoutes::from_authority_state(state);
        let shares = ops::resolve_effective_pen_shares(state, rec, now_unix);
        self.update(shares, rec.allowed_relay_urls.clone(), authority);
        self.update_connect_services(
            ops::resolve_effective_connect_services(state, rec),
            rec.pinned_stream_hosts.clone(),
            rec.orphaned_stream_slugs.clone(),
        );
    }

    /// Clears all routes, authority sets, relays, gossip frames, and direct hints on revocation or freeze.
    pub fn clear(&mut self) {
        self.resolved_shares.clear();
        self.resolved_connect_services.clear();
        self.pinned_stream_hosts.clear();
        self.orphaned_stream_slugs.clear();
        self.allowed_relay_urls.clear();
        self.recent_gossip_cbor.clear();
        self.direct_addrs.clear();
        self.active_members.clear();
        self.active_hosts.clear();
        self.owner_epoch = 0;
    }

    /// Sets optional direct socket address hints for a specific host public key.
    pub fn set_direct_addrs(&mut self, host_pubkey: Ed25519PublicKey, addrs: Vec<SocketAddr>) {
        if addrs.is_empty() {
            self.direct_addrs.remove(&host_pubkey);
        } else {
            self.direct_addrs.insert(host_pubkey, addrs);
        }
    }

    /// Resolves a validated [`ShareLabel`] to the owning host's [`PeerEndpointAddr`] at `now_unix`,
    /// enforcing fail-closed:
    /// 1. Exact ownership match from [`ops::resolve_effective_pen_shares`] (Owner `DirectorySnapshot`
    ///    or anti-hijack pinned `SignedHostShares` — NEVER another host that merely holds a cert!).
    /// 2. `self.active_hosts.contains(&route.host_pubkey)` (`C4`).
    /// 3. Active non-expired Layer-0 `CertGrant` (`route.grant_expires_at_unix > now_unix`).
    pub fn resolve_at(&self, label: &ShareLabel, now_unix: i64) -> Option<PeerEndpointAddr> {
        let scope_key = canonical_share_scope_key(label.share());
        let route = self.resolved_shares.get(&scope_key)?;

        // Fail-closed C4: target host MUST be an active verified Layer-0 server (`is_host_active`).
        if !self.active_hosts.contains(&route.host_pubkey) {
            return None;
        }
        // Fail-closed grant expiry re-check at dial time.
        if route.grant_expires_at_unix <= now_unix {
            return None;
        }

        let mut addr = PeerEndpointAddr::new(*route.host_pubkey.as_bytes());
        for relay in &self.allowed_relay_urls {
            addr = addr.with_relay_url(relay.clone());
        }
        if let Some(hints) = self.direct_addrs.get(&route.host_pubkey) {
            for socket_addr in hints {
                addr = addr.with_direct_addr(*socket_addr);
            }
        }
        Some(addr)
    }

    /// Resolves a validated [`ShareLabel`] using current wall-clock Unix time.
    pub fn resolve(&self, label: &ShareLabel) -> Option<PeerEndpointAddr> {
        self.resolve_at(label, ops::unix_now_secs())
    }
}

/// Live [`ShareHostResolver`] backed by a shared [`LivePenRouteTable`].
#[derive(Debug, Clone)]
pub struct DynamicShareHostResolver {
    routes: Arc<RwLock<LivePenRouteTable>>,
}

impl DynamicShareHostResolver {
    /// Wraps a shared [`LivePenRouteTable`].
    pub fn new(routes: Arc<RwLock<LivePenRouteTable>>) -> Self {
        Self { routes }
    }

    /// Returns a clone of the shared route table handle.
    pub fn routes(&self) -> &Arc<RwLock<LivePenRouteTable>> {
        &self.routes
    }

    /// Returns a [`GossipProvider`] closure reading the latest verified Layer-0 gossip CBOR frames.
    pub fn gossip_provider(&self) -> GossipProvider {
        let routes = Arc::clone(&self.routes);
        Arc::new(move || {
            routes
                .read()
                .expect("route table rwlock poisoned")
                .recent_gossip_cbor
                .clone()
        })
    }
}

impl ShareHostResolver for DynamicShareHostResolver {
    fn resolve_host(&self, label: &ShareLabel) -> Option<PeerEndpointAddr> {
        self.routes
            .read()
            .expect("route table rwlock poisoned")
            .resolve(label)
    }
}

/// Extracts up to `max_entries` (capped at [`MAX_DAEMON_GOSSIP_ENTRIES`]) newest verified
/// Layer-0 entry canonical CBOR frames from `state` in ascending `seq` order, bounded by
/// [`MAX_PREAMBLE_GOSSIP_ENTRY_BYTES`] per entry and [`MAX_DAEMON_GOSSIP_TOTAL_BYTES`] total.
pub fn extract_recent_gossip_cbor(state: &AuthorityState, max_entries: usize) -> Vec<Vec<u8>> {
    let cap = max_entries.min(MAX_DAEMON_GOSSIP_ENTRIES);
    if cap == 0 || state.head_seq() == 0 {
        return Vec::new();
    }
    let mut selected = Vec::with_capacity(cap);
    let mut total_bytes: usize = 0;

    for seq in (1..=state.head_seq()).rev() {
        if selected.len() >= cap {
            break;
        }
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        let Ok(cbor) = entry.to_canonical_cbor() else {
            continue;
        };
        if cbor.is_empty() || cbor.len() > MAX_PREAMBLE_GOSSIP_ENTRY_BYTES {
            continue;
        }
        if total_bytes.saturating_add(cbor.len()) > MAX_DAEMON_GOSSIP_TOTAL_BYTES {
            continue;
        }
        total_bytes = total_bytes.saturating_add(cbor.len());
        selected.push(cbor);
    }

    selected.reverse();
    selected
}
