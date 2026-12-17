//! Dynamic per-pen share-to-host route table, [`ShareHostResolver`] implementation,
//! fail-closed Layer-0 `is_host_active` & Sub-Pen membership enforcement (`C4`, `#4371`, `#4375`),
//! and verified Layer-0 peer gossip extraction for outgoing `ALPN_WEB` streams.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, SubPenId};
use hogman_net::preamble::{MAX_PREAMBLE_GOSSIP_ENTRY_BYTES, MAX_PREAMBLE_TOTAL_BYTES};
use hogman_net::transport::PeerEndpointAddr;

use crate::blind_proxy::{GossipProvider, ShareHostResolver};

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
    pub active_hosts: HashSet<Ed25519PublicKey>,
    pub active_subpens: HashSet<SubPenId>,
    pub subpen_members: HashMap<SubPenId, HashSet<Ed25519PublicKey>>,
    pub subpen_admins: HashMap<SubPenId, HashSet<Ed25519PublicKey>>,
    pub recent_gossip_cbor: Vec<Vec<u8>>,
}

impl VerifiedAuthorityRoutes {
    /// Extracts active servers (`is_host_active`), Sub-Pen membership/admin tables, and
    /// recent Layer-0 gossip frames strictly from a verified [`AuthorityState`].
    ///
    /// Returns empty sets when the pen is frozen due to active-epoch equivocation.
    pub fn from_authority_state(state: &AuthorityState) -> Self {
        if state.is_frozen() {
            return Self::default();
        }
        let active_hosts = state
            .active_devices()
            .keys()
            .copied()
            .filter(|pk| state.is_host_active(pk))
            .collect();
        let active_subpens = state.subpen_commits().keys().copied().collect();
        let subpen_members = state
            .subpen_members()
            .iter()
            .map(|(id, set)| (*id, set.iter().copied().collect()))
            .collect();
        let subpen_admins = state
            .subpen_admins()
            .iter()
            .map(|(id, set)| (*id, set.iter().copied().collect()))
            .collect();
        let recent_gossip_cbor = extract_recent_gossip_cbor(state, MAX_DAEMON_GOSSIP_ENTRIES);
        Self {
            active_hosts,
            active_subpens,
            subpen_members,
            subpen_admins,
            recent_gossip_cbor,
        }
    }
}

/// Mutable in-memory routing snapshot for a single active pen.
#[derive(Debug, Clone, Default)]
pub struct LivePenRouteTable {
    pub directory: Option<DirectorySnapshot>,
    pub allowed_relay_urls: Vec<Url>,
    pub recent_gossip_cbor: Vec<Vec<u8>>,
    pub direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
    /// Verified Layer-0 active server (`is_host_active`) public keys.
    pub active_hosts: HashSet<Ed25519PublicKey>,
    /// Verified Layer-0 active Sub-Pen commitments (`subpen_commits`).
    pub active_subpens: HashSet<SubPenId>,
    /// Verified Layer-0 Sub-Pen member sets (`subpen_members`).
    pub subpen_members: HashMap<SubPenId, HashSet<Ed25519PublicKey>>,
    /// Verified Layer-0 Sub-Pen admin sets (`subpen_admins`).
    pub subpen_admins: HashMap<SubPenId, HashSet<Ed25519PublicKey>>,
    /// Optional local client device key used to enforce Sub-Pen membership on Sub-Pen shares.
    pub local_device_pubkey: Option<Ed25519PublicKey>,
}

impl LivePenRouteTable {
    /// Creates a new [`LivePenRouteTable`] populated from verified Layer-0 authority routes.
    pub fn new(
        directory: Option<DirectorySnapshot>,
        allowed_relay_urls: Vec<Url>,
        authority: VerifiedAuthorityRoutes,
        direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
        local_device_pubkey: Option<Ed25519PublicKey>,
    ) -> Self {
        Self {
            directory,
            allowed_relay_urls,
            recent_gossip_cbor: authority.recent_gossip_cbor,
            direct_addrs,
            active_hosts: authority.active_hosts,
            active_subpens: authority.active_subpens,
            subpen_members: authority.subpen_members,
            subpen_admins: authority.subpen_admins,
            local_device_pubkey,
        }
    }

    /// Updates directory, allowed relay URLs, and verified Layer-0 authority sets in place,
    /// preserving any configured direct address hints and `local_device_pubkey`.
    pub fn update(
        &mut self,
        directory: Option<DirectorySnapshot>,
        allowed_relay_urls: Vec<Url>,
        authority: VerifiedAuthorityRoutes,
    ) {
        self.directory = directory;
        self.allowed_relay_urls = allowed_relay_urls;
        self.recent_gossip_cbor = authority.recent_gossip_cbor;
        self.active_hosts = authority.active_hosts;
        self.active_subpens = authority.active_subpens;
        self.subpen_members = authority.subpen_members;
        self.subpen_admins = authority.subpen_admins;
    }

    /// Clears all routes, authority sets, relays, gossip frames, and direct hints on revocation or freeze.
    pub fn clear(&mut self) {
        self.directory = None;
        self.allowed_relay_urls.clear();
        self.recent_gossip_cbor.clear();
        self.direct_addrs.clear();
        self.active_hosts.clear();
        self.active_subpens.clear();
        self.subpen_members.clear();
        self.subpen_admins.clear();
    }

    /// Sets optional direct socket address hints for a specific host public key.
    pub fn set_direct_addrs(&mut self, host_pubkey: Ed25519PublicKey, addrs: Vec<SocketAddr>) {
        if addrs.is_empty() {
            self.direct_addrs.remove(&host_pubkey);
        } else {
            self.direct_addrs.insert(host_pubkey, addrs);
        }
    }

    /// Resolves a validated [`ShareLabel`] to the target host's [`PeerEndpointAddr`],
    /// enforcing fail-closed Layer-0 `is_host_active` (`C4`) and Sub-Pen eligibility:
    ///
    /// 1. Matches a [`hogman_dag::ShareDefinition`] in `directory` strictly on `share_slug` and scope.
    /// 2. Enforces `self.active_hosts.contains(&def.host_pubkey)` fail-closed (rejects demoted,
    ///    revoked, or personal `is_host=false` devices even if still listed in the directory).
    /// 3. For Sub-Pen shares (`def.subpen_id == Some(sp_id)`), enforces that `sp_id` exists in
    ///    verified Layer-0 authority state, AND (when `local_device_pubkey` is set) that this
    ///    client device is an active member/admin of `sp_id`.
    pub fn resolve(&self, label: &ShareLabel) -> Option<PeerEndpointAddr> {
        let dir = self.directory.as_ref()?;
        let def = dir.shares.values().find(|def| {
            if def.share_slug != label.share() {
                return false;
            }
            match label.subpen() {
                None => def.subpen_id.is_none(),
                Some(sp) => def
                    .subpen_id
                    .and_then(|id| dir.subpens.get(&id))
                    .is_some_and(|profile| profile.slug == sp),
            }
        })?;

        // Fail-closed C4: target host MUST be an active verified Layer-0 server (`is_host_active`).
        if !self.active_hosts.contains(&def.host_pubkey) {
            return None;
        }

        if let Some(sp_id) = def.subpen_id {
            let subpen_exists = self.active_subpens.contains(&sp_id)
                || self.subpen_members.contains_key(&sp_id)
                || self.subpen_admins.contains_key(&sp_id);
            if !subpen_exists {
                return None;
            }
            if let Some(local_pk) = self.local_device_pubkey {
                let is_member_or_admin = self
                    .subpen_members
                    .get(&sp_id)
                    .is_some_and(|members| members.contains(&local_pk))
                    || self
                        .subpen_admins
                        .get(&sp_id)
                        .is_some_and(|admins| admins.contains(&local_pk));
                if !is_member_or_admin {
                    return None;
                }
            }
        }

        let mut addr = PeerEndpointAddr::new(*def.host_pubkey.as_bytes());
        for relay in &self.allowed_relay_urls {
            addr = addr.with_relay_url(relay.clone());
        }
        if let Some(hints) = self.direct_addrs.get(&def.host_pubkey) {
            for socket_addr in hints {
                addr = addr.with_direct_addr(*socket_addr);
            }
        }
        Some(addr)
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
