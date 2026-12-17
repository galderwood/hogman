//! Dynamic per-pen share-to-host route table, [`ShareHostResolver`] implementation,
//! and verified Layer-0 peer gossip extraction for outgoing `ALPN_WEB` streams.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey};
use hogman_net::preamble::{MAX_PREAMBLE_GOSSIP_ENTRY_BYTES, MAX_PREAMBLE_TOTAL_BYTES};
use hogman_net::transport::PeerEndpointAddr;

use crate::blind_proxy::{GossipProvider, ShareHostResolver};

/// Maximum number of recent verified Layer-0 entry CBOR frames carried as peer gossip
/// in each outgoing `ALPN_WEB` [`hogman_net::preamble::WebStreamPreamble`].
pub const MAX_DAEMON_GOSSIP_ENTRIES: usize = 8;

/// Conservative cumulative byte cap for outgoing gossip frames so the total
/// `WebStreamPreamble` always stays well below [`MAX_PREAMBLE_TOTAL_BYTES`].
const MAX_DAEMON_GOSSIP_TOTAL_BYTES: usize = MAX_PREAMBLE_TOTAL_BYTES / 2;

/// Mutable in-memory routing snapshot for a single active pen.
#[derive(Debug, Clone, Default)]
pub struct LivePenRouteTable {
    pub directory: Option<DirectorySnapshot>,
    pub allowed_relay_urls: Vec<Url>,
    pub recent_gossip_cbor: Vec<Vec<u8>>,
    pub direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
}

impl LivePenRouteTable {
    /// Creates a new [`LivePenRouteTable`].
    pub fn new(
        directory: Option<DirectorySnapshot>,
        allowed_relay_urls: Vec<Url>,
        recent_gossip_cbor: Vec<Vec<u8>>,
        direct_addrs: HashMap<Ed25519PublicKey, Vec<SocketAddr>>,
    ) -> Self {
        Self {
            directory,
            allowed_relay_urls,
            recent_gossip_cbor,
            direct_addrs,
        }
    }

    /// Updates directory, allowed relay URLs, and verified Layer-0 gossip frames in place,
    /// preserving any configured direct address hints.
    pub fn update(
        &mut self,
        directory: Option<DirectorySnapshot>,
        allowed_relay_urls: Vec<Url>,
        recent_gossip_cbor: Vec<Vec<u8>>,
    ) {
        self.directory = directory;
        self.allowed_relay_urls = allowed_relay_urls;
        self.recent_gossip_cbor = recent_gossip_cbor;
    }

    /// Clears all routes, relays, gossip frames, and direct hints on revocation or freeze.
    pub fn clear(&mut self) {
        self.directory = None;
        self.allowed_relay_urls.clear();
        self.recent_gossip_cbor.clear();
        self.direct_addrs.clear();
    }

    /// Sets optional direct socket address hints for a specific host public key.
    pub fn set_direct_addrs(&mut self, host_pubkey: Ed25519PublicKey, addrs: Vec<SocketAddr>) {
        if addrs.is_empty() {
            self.direct_addrs.remove(&host_pubkey);
        } else {
            self.direct_addrs.insert(host_pubkey, addrs);
        }
    }

    /// Resolves a validated [`ShareLabel`] to the target host's [`PeerEndpointAddr`].
    ///
    /// Matches a [`hogman_dag::ShareDefinition`] strictly on:
    /// - `def.share_slug == label.share()`
    /// - Scope match:
    ///   - `label.subpen() == None` -> `def.subpen_id.is_none()`
    ///   - `label.subpen() == Some(sp)` -> `dir.subpens.get(&subpen_id).map(|p| p.slug == sp).unwrap_or(false)`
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
