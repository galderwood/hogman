//! Per-tier rate limits, token bucket, rolling per-pen byte window, outer TCP/IP guards,
//! and Free/Paid pool connection capacity admission state.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use iroh_relay::protos::handshake::RelayUrls;
use iroh_relay::protos::relay::PER_CLIENT_SEND_QUEUE_DEPTH;
use tokio::sync::OwnedSemaphorePermit;

use super::RelayRouter;
use crate::acl::PeerAcl;
use crate::{PeerId, PlanTier, RelayError, Result};

/// Minimum percentage of global connection capacity strictly reserved for Paid pens.
pub const MIN_PAID_RESERVE_PERCENT: u8 = 30;

/// Number of sliding sub-buckets inside each per-pen rolling byte window.
const ROLLING_SUB_BUCKETS: usize = 10;

/// Per-tier rate-limiting parameters (per-device token bucket + per-pen rolling byte cap).
#[derive(Debug, Clone, Copy)]
pub struct TierRateLimits {
    /// Sustained per-device bytes/sec allowed across all WS payload bytes.
    pub device_bytes_per_sec: u64,
    /// Burst ceiling for the per-device token bucket.
    pub device_burst_bytes: u64,
    /// Rolling byte budget shared across all devices in one pen (`GroupID`).
    pub pen_rolling_byte_cap: u64,
    /// Duration of the rolling window for `pen_rolling_byte_cap`.
    pub pen_rolling_window: Duration,
}

impl TierRateLimits {
    /// Default conservative Free-tier limits.
    pub fn default_free() -> Self {
        Self {
            device_bytes_per_sec: 2 * 1024 * 1024, // 2 MiB/s
            device_burst_bytes: 512 * 1024,        // 512 KiB burst
            pen_rolling_byte_cap: 100 * 1024 * 1024, // 100 MiB / 60 s
            pen_rolling_window: Duration::from_secs(60),
        }
    }

    /// Default generous Paid-tier limits.
    pub fn default_paid() -> Self {
        Self {
            device_bytes_per_sec: 25 * 1024 * 1024, // 25 MiB/s
            device_burst_bytes: 4 * 1024 * 1024,    // 4 MiB burst
            pen_rolling_byte_cap: 1024 * 1024 * 1024, // 1 GiB / 60 s
            pen_rolling_window: Duration::from_secs(60),
        }
    }
}

/// Configuration for [`RelayRouter`].
#[derive(Debug, Clone)]
pub struct RouterConfig {
    /// Canonical public relay URL(s) verified by `handshake::serverside_url_bound` (V3).
    pub relay_urls: RelayUrls,
    /// Global active WebSocket connection cap.
    pub max_total_connections: usize,
    /// Percentage of `max_total_connections` strictly reserved for `PlanTier::Paid` (`>= 30`).
    pub paid_reserve_percent: u8,
    pub free_limits: TierRateLimits,
    pub paid_limits: TierRateLimits,
    /// Server-to-client keepalive ping interval.
    pub ping_interval: Duration,
    /// Server-to-client pong timeout (fed into `PingTracker`).
    pub ping_timeout: Duration,
    /// Write timeout for outbound WebSocket frames.
    pub write_timeout: Duration,
    /// Handshake/auth completion timeout after WebSocket upgrade.
    pub establish_timeout: Duration,
    /// Per-connection burst limit for `ClientToRelayMsg::Ping`.
    pub client_ping_burst: u32,
    /// Per-connection sustained rate (pings/sec) for `ClientToRelayMsg::Ping`.
    pub client_ping_per_sec: f64,
    /// Public-key decode LRU cache capacity.
    pub key_cache_capacity: usize,
    /// Bounded outbound datagram queue depth per peer.
    pub send_queue_depth: usize,
}

impl RouterConfig {
    /// Builds a hardened V3-only [`RouterConfig`] from one or more canonical relay URL strings.
    pub fn new(relay_url_strs: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut parsed = Vec::new();
        for raw in relay_url_strs {
            let url = raw
                .parse()
                .map_err(|err| RelayError::Config(format!("invalid relay URL '{raw}': {err}")))?;
            parsed.push(url);
        }
        let relay_urls = RelayUrls::new(parsed)
            .map_err(|err| RelayError::Config(format!("invalid relay_urls: {err}")))?;
        Ok(Self {
            relay_urls,
            max_total_connections: 10_000,
            paid_reserve_percent: MIN_PAID_RESERVE_PERCENT,
            free_limits: TierRateLimits::default_free(),
            paid_limits: TierRateLimits::default_paid(),
            ping_interval: Duration::from_secs(15),
            ping_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            establish_timeout: Duration::from_secs(15),
            client_ping_burst: 10,
            client_ping_per_sec: 2.0,
            key_cache_capacity: 4096,
            send_queue_depth: PER_CLIENT_SEND_QUEUE_DEPTH,
        })
    }

    /// Maximum concurrent Free-tier connections allowed while reserving `>= 30%` for Paid.
    pub fn max_free_connections(&self) -> usize {
        let pct = usize::from(self.paid_reserve_percent.clamp(MIN_PAID_RESERVE_PERCENT, 100));
        let reserved_for_paid = (self.max_total_connections.saturating_mul(pct)).div_ceil(100);
        self.max_total_connections.saturating_sub(reserved_for_paid)
    }
}

/// Simple token bucket used for per-device byte shaping and per-connection Ping caps.
#[derive(Debug)]
pub(super) struct TokenBucket {
    tokens: f64,
    max_burst: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub(super) fn new(max_burst: u64, refill_per_sec: f64) -> Self {
        let max_burst = (max_burst.max(1)) as f64;
        Self {
            tokens: max_burst,
            max_burst,
            refill_per_sec: refill_per_sec.max(0.1),
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.max_burst);
            self.last_refill = now;
        }
    }

    /// Charges `cost` unconditionally (used for control frames so ALL WS bytes are counted).
    pub(super) fn charge_unconditional(&mut self, cost: u64, now: Instant) {
        self.refill(now);
        self.tokens = (self.tokens - cost as f64).max(0.0);
    }

    /// Attempts to consume `cost` tokens. Returns `true` if allowed, `false` if throttled.
    pub(super) fn try_consume(&mut self, cost: u64, now: Instant) -> bool {
        self.refill(now);
        let cost_f = cost as f64;
        if self.tokens >= cost_f {
            self.tokens -= cost_f;
            true
        } else {
            false
        }
    }
}

/// Per-pen (`GroupID`) rolling byte cap across all devices in the pen.
#[derive(Debug)]
pub(super) struct RollingByteWindow {
    inner: Mutex<RollingWindowState>,
}

#[derive(Debug)]
struct RollingWindowState {
    buckets: [u64; ROLLING_SUB_BUCKETS],
    bucket_len: Duration,
    cursor: usize,
    cursor_started_at: Instant,
    total: u64,
}

impl RollingByteWindow {
    pub(super) fn new(window: Duration) -> Self {
        let bucket_len = (window / (ROLLING_SUB_BUCKETS as u32)).max(Duration::from_millis(10));
        Self {
            inner: Mutex::new(RollingWindowState {
                buckets: [0; ROLLING_SUB_BUCKETS],
                bucket_len,
                cursor: 0,
                cursor_started_at: Instant::now(),
                total: 0,
            }),
        }
    }

    fn advance(state: &mut RollingWindowState, now: Instant) {
        let elapsed = now.saturating_duration_since(state.cursor_started_at);
        let steps = (elapsed.as_nanos() / state.bucket_len.as_nanos()) as usize;
        if steps == 0 {
            return;
        }
        if steps >= ROLLING_SUB_BUCKETS {
            state.buckets = [0; ROLLING_SUB_BUCKETS];
            state.total = 0;
            state.cursor = 0;
            state.cursor_started_at = now;
            return;
        }
        for _ in 0..steps {
            state.cursor = (state.cursor + 1) % ROLLING_SUB_BUCKETS;
            state.total = state.total.saturating_sub(state.buckets[state.cursor]);
            state.buckets[state.cursor] = 0;
        }
        state.cursor_started_at += state.bucket_len * (steps as u32);
    }

    /// Always records WS payload bytes (e.g. Ping/Pong) so ALL WS payload bytes are accounted.
    pub(super) fn record_unconditional(&self, bytes: u64, now: Instant) {
        let mut st = self.inner.lock().expect("poisoned");
        Self::advance(&mut st, now);
        let idx = st.cursor;
        st.buckets[idx] = st.buckets[idx].saturating_add(bytes);
        st.total = st.total.saturating_add(bytes);
    }

    /// Records `bytes` if within `cap`; returns `false` when the pen rolling byte cap is exceeded.
    pub(super) fn try_consume(&self, bytes: u64, cap: u64, now: Instant) -> bool {
        let mut st = self.inner.lock().expect("poisoned");
        Self::advance(&mut st, now);
        if st.total.saturating_add(bytes) > cap {
            return false;
        }
        let idx = st.cursor;
        st.buckets[idx] = st.buckets[idx].saturating_add(bytes);
        st.total = st.total.saturating_add(bytes);
        true
    }

    /// Returns the current rolling byte total after advancing expired sub-buckets.
    pub(super) fn current_total(&self, now: Instant) -> u64 {
        let mut st = self.inner.lock().expect("poisoned");
        Self::advance(&mut st, now);
        st.total
    }

    /// Returns `true` once all sub-buckets have expired and retained zero bytes.
    pub(super) fn is_expired(&self, now: Instant) -> bool {
        self.current_total(now) == 0
    }
}

/// Distinguishes ACL authentication rejection (`Access::Deny`) from relay capacity
/// exhaustion (RFC 6455 `1013 Try Again Later`, NEVER `Access::Deny`) (`#4322 #2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdmissionReject {
    Unauthorized(&'static str),
    CapacityFull(&'static str),
}

#[derive(Debug, Default)]
pub(super) struct AdmissionState {
    /// Tracks peers currently between capacity admission and final registration so
    /// concurrent reconnects cannot race on `replacing_existing` or double-count slots.
    pub(super) in_flight: HashMap<PeerId, InFlightEntry>,
    /// Number of in-flight `Paid -> Free` replacements that have pre-reserved a Free slot.
    pub(super) pending_free_swaps: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct InFlightEntry {
    pub(super) ticket_id: u64,
    pub(super) mode: InFlightMode,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum InFlightMode {
    /// Dedicated capacity slot already reflected in `connections_active` + `counted_tier`.
    Reserved { counted_tier: PlanTier },
    /// Reusing the slot of currently active `old_conn_id` without double-counting `connections_active`.
    Replacing {
        old_conn_id: u64,
        old_tier: PlanTier,
        new_tier: PlanTier,
    },
}

pub(super) struct AdmissionTicket {
    pub(super) router: Arc<RelayRouter>,
    pub(super) peer_id: PeerId,
    pub(super) ticket_id: u64,
    pub(super) committed: bool,
}

impl Drop for AdmissionTicket {
    fn drop(&mut self) {
        if !self.committed {
            self.router.abort_admission(self.peer_id, self.ticket_id);
        }
    }
}

pub(super) struct TcpConnGuards {
    pub(super) _global_permit: OwnedSemaphorePermit,
    pub(super) _ip_guard: TcpIpGuard,
}

pub(super) struct TcpIpGuard {
    map: Arc<DashMap<IpAddr, usize>>,
    ip: IpAddr,
}

impl TcpIpGuard {
    pub(super) fn try_acquire(
        map: Arc<DashMap<IpAddr, usize>>,
        ip: IpAddr,
        limit: usize,
    ) -> Option<Self> {
        let mut entry = map.entry(ip).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        drop(entry);
        Some(Self { map, ip })
    }
}

impl Drop for TcpIpGuard {
    fn drop(&mut self) {
        self.map.remove_if_mut(&self.ip, |_, count| {
            *count = count.saturating_sub(1);
            *count == 0
        });
    }
}

impl RelayRouter {
    pub(super) fn try_begin_admission(
        self: &Arc<Self>,
        peer_id: PeerId,
    ) -> std::result::Result<(PeerAcl, AdmissionTicket), AdmissionReject> {
        let _peer_guard = self.lock_peer(&peer_id);

        let Some(acl) = self.acl_store.lookup_active(&peer_id) else {
            return Err(AdmissionReject::Unauthorized("peer revoked or unauthorized"));
        };

        let existing = self.peer_index.get(&peer_id).and_then(|idx| {
            let (old_group, old_conn_id) = *idx.value();
            self.groups.get(&old_group).and_then(|map| {
                map.get(&peer_id)
                    .filter(|h| h.conn_id == old_conn_id)
                    .map(|h| (old_conn_id, h.tier))
            })
        });

        let mut adm = self.admission_lock.lock().expect("poisoned");

        // Reject duplicate concurrent handshakes for the same PeerId so a burst of
        // concurrent Free reconnects cannot all see `replacing_existing == true`.
        if adm.in_flight.contains_key(&peer_id) {
            return Err(AdmissionReject::CapacityFull(
                "concurrent handshake already in progress for peer",
            ));
        }

        let total = self
            .metrics
            .connections_active
            .load(Ordering::Relaxed)
            .max(0) as usize;
        let free = self
            .metrics
            .connections_free_active
            .load(Ordering::Relaxed)
            .max(0) as usize;
        let effective_free = free.saturating_add(adm.pending_free_swaps);

        let ticket_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let mode = match existing {
            Some((old_conn_id, old_tier)) => {
                // Reconnecting an already-connected peer reuses its existing slot without
                // double-counting `connections_active`. If transitioning Paid -> Free,
                // verify Free-pool reserve capacity first!
                if old_tier == PlanTier::Paid && acl.tier == PlanTier::Free {
                    if effective_free >= self.config.max_free_connections() {
                        return Err(AdmissionReject::CapacityFull(
                            "relay capacity reserved for paid pens",
                        ));
                    }
                    adm.pending_free_swaps += 1;
                }
                InFlightMode::Replacing {
                    old_conn_id,
                    old_tier,
                    new_tier: acl.tier,
                }
            }
            None => {
                if total >= self.config.max_total_connections {
                    return Err(AdmissionReject::CapacityFull(
                        "relay capacity limit reached",
                    ));
                }
                if acl.tier == PlanTier::Free
                    && effective_free >= self.config.max_free_connections()
                {
                    return Err(AdmissionReject::CapacityFull(
                        "relay capacity reserved for paid pens",
                    ));
                }
                self.increment_tier_counters(acl.tier);
                InFlightMode::Reserved {
                    counted_tier: acl.tier,
                }
            }
        };

        adm.in_flight
            .insert(peer_id, InFlightEntry { ticket_id, mode });
        Ok((
            acl,
            AdmissionTicket {
                router: self.clone(),
                peer_id,
                ticket_id,
                committed: false,
            },
        ))
    }

    pub(super) fn abort_admission(&self, peer_id: PeerId, ticket_id: u64) {
        let _peer_guard = self.lock_peer(&peer_id);
        let mut adm = self.admission_lock.lock().expect("poisoned");
        let should_remove = adm
            .in_flight
            .get(&peer_id)
            .is_some_and(|e| e.ticket_id == ticket_id);
        if !should_remove {
            return;
        }
        if let Some(entry) = adm.in_flight.remove(&peer_id) {
            match entry.mode {
                InFlightMode::Reserved { counted_tier } => {
                    self.decrement_tier_counters(counted_tier);
                }
                InFlightMode::Replacing {
                    old_tier, new_tier, ..
                } => {
                    if old_tier == PlanTier::Paid && new_tier == PlanTier::Free {
                        adm.pending_free_swaps = adm.pending_free_swaps.saturating_sub(1);
                    }
                }
            }
        }
    }

    fn increment_tier_counters(&self, tier: PlanTier) {
        self.metrics
            .connections_active
            .fetch_add(1, Ordering::Relaxed);
        match tier {
            PlanTier::Free => {
                self.metrics
                    .connections_free_active
                    .fetch_add(1, Ordering::Relaxed);
            }
            PlanTier::Paid => {
                self.metrics
                    .connections_paid_active
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn decrement_tier_counters(&self, tier: PlanTier) {
        self.metrics
            .connections_active
            .fetch_sub(1, Ordering::Relaxed);
        match tier {
            PlanTier::Free => {
                self.metrics
                    .connections_free_active
                    .fetch_sub(1, Ordering::Relaxed);
            }
            PlanTier::Paid => {
                self.metrics
                    .connections_paid_active
                    .fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// Releases a live socket's capacity slot — or transfers it atomically to an in-flight
    /// replacement handshake for the same `peer_id` without ever double-counting.
    ///
    /// Caller MUST hold `self.lock_peer(&peer_id)`.
    pub(super) fn release_or_transfer_slot_locked(
        &self,
        peer_id: PeerId,
        conn_id: u64,
        tier: PlanTier,
        slot_released: &AtomicBool,
    ) {
        let mut adm = self.admission_lock.lock().expect("poisoned");
        if slot_released.swap(true, Ordering::AcqRel) {
            return;
        }
        self.metrics
            .disconnects_total
            .fetch_add(1, Ordering::Relaxed);

        let adm = &mut *adm;
        if let Some(in_flight) = adm.in_flight.get_mut(&peer_id)
            && let InFlightMode::Replacing {
                old_conn_id,
                old_tier,
                new_tier,
            } = in_flight.mode
            && old_conn_id == conn_id
        {
            if old_tier == PlanTier::Paid && new_tier == PlanTier::Free {
                adm.pending_free_swaps = adm.pending_free_swaps.saturating_sub(1);
                self.metrics
                    .connections_paid_active
                    .fetch_sub(1, Ordering::Relaxed);
                self.metrics
                    .connections_free_active
                    .fetch_add(1, Ordering::Relaxed);
            } else if old_tier == PlanTier::Free && new_tier == PlanTier::Paid {
                self.metrics
                    .connections_free_active
                    .fetch_sub(1, Ordering::Relaxed);
                self.metrics
                    .connections_paid_active
                    .fetch_add(1, Ordering::Relaxed);
            }
            in_flight.mode = InFlightMode::Reserved {
                counted_tier: new_tier,
            };
            return;
        }

        self.decrement_tier_counters(tier);
    }
}
