//! Replay-protection nonce cache, Genesis per-IP/global rate limiter, SSE stream caps,
//! and peer IP extraction.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use hogman_dag::{Ed25519PublicKey, GroupId, InviteId};

use super::server::PublicConnectInfo;
use super::MAX_REQUEST_CLOCK_SKEW_SECS;
use crate::{RegistryError, Result};

/// Normalizes a client IP for per-IP Genesis rate-limit bucketing (`#4322 #10`):
/// - IPv4 -> exact `/32`
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> IPv4 `/32`
/// - IPv6 -> `/64` prefix mask (prevents trivial `/64` host-ID rotation bypass)
pub fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            let segs = v6.segments();
            IpAddr::V6(Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0))
        }
    }
}

/// Concurrent SSE `/watch` stream cap tracker (per-pen, per-caller, and global) with RAII slot
/// release (`#4322 #10`, `#4324`).
pub(super) struct SseConnectionTracker {
    max_per_pen: usize,
    max_per_caller: usize,
    max_global: usize,
    inner: Mutex<SseTrackerState>,
}

struct SseTrackerState {
    global: usize,
    per_pen: HashMap<GroupId, usize>,
    per_caller: HashMap<Ed25519PublicKey, usize>,
}

pub(super) struct SseConnectionGuard {
    tracker: Arc<SseConnectionTracker>,
    group_id: GroupId,
    caller: Ed25519PublicKey,
}

impl Drop for SseConnectionGuard {
    fn drop(&mut self) {
        let mut guard = self.tracker.inner.lock().expect("sse tracker lock poisoned");
        guard.global = guard.global.saturating_sub(1);
        if let Some(cnt) = guard.per_pen.get_mut(&self.group_id) {
            if *cnt <= 1 {
                guard.per_pen.remove(&self.group_id);
            } else {
                *cnt -= 1;
            }
        }
        if let Some(cnt) = guard.per_caller.get_mut(&self.caller) {
            if *cnt <= 1 {
                guard.per_caller.remove(&self.caller);
            } else {
                *cnt -= 1;
            }
        }
    }
}

impl SseConnectionTracker {
    pub(super) fn new(max_per_pen: usize, max_per_caller: usize, max_global: usize) -> Self {
        Self {
            max_per_pen: max_per_pen.max(1),
            max_per_caller: max_per_caller.max(1),
            max_global: max_global.max(1),
            inner: Mutex::new(SseTrackerState {
                global: 0,
                per_pen: HashMap::new(),
                per_caller: HashMap::new(),
            }),
        }
    }

    pub(super) fn try_acquire(
        self: &Arc<Self>,
        group_id: GroupId,
        caller: Ed25519PublicKey,
    ) -> Result<SseConnectionGuard> {
        let mut guard = self.inner.lock().expect("sse tracker lock poisoned");
        if guard.global >= self.max_global {
            return Err(RegistryError::ServiceUnavailable(
                "global SSE watch stream limit reached; retry shortly".to_owned(),
            ));
        }
        let pen_cnt = guard.per_pen.get(&group_id).copied().unwrap_or(0);
        if pen_cnt >= self.max_per_pen {
            return Err(RegistryError::ServiceUnavailable(
                "per-pen SSE watch stream limit reached; retry shortly".to_owned(),
            ));
        }
        let caller_cnt = guard.per_caller.get(&caller).copied().unwrap_or(0);
        if caller_cnt >= self.max_per_caller {
            return Err(RegistryError::ServiceUnavailable(
                "per-caller SSE watch stream limit reached; retry shortly".to_owned(),
            ));
        }
        guard.global += 1;
        *guard.per_pen.entry(group_id).or_insert(0) += 1;
        *guard.per_caller.entry(caller).or_insert(0) += 1;
        Ok(SseConnectionGuard {
            tracker: Arc::clone(self),
            group_id,
            caller,
        })
    }
}

/// Bounded fail-closed replay-protection nonce cache for Ed25519 request proofs.
///
/// Never evicts unexpired nonces; enforces both per-caller and global active caps and
/// fails closed with `503 Service Unavailable` when capacity is saturated.
pub(super) struct NonceCache {
    max_global: usize,
    max_per_caller: usize,
    inner: Mutex<NonceCacheInner>,
}

struct NonceCacheInner {
    seen: HashMap<([u8; 32], String), i64>,
    per_caller: HashMap<[u8; 32], usize>,
    order: VecDeque<(([u8; 32], String), i64)>,
}

impl NonceCacheInner {
    fn decrement_caller(&mut self, pubkey: [u8; 32]) {
        if let Some(cnt) = self.per_caller.get_mut(&pubkey) {
            if *cnt <= 1 {
                self.per_caller.remove(&pubkey);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn prune_front_expired(&mut self, expiry_cutoff: i64) {
        while let Some((_, ts)) = self.order.front() {
            if *ts < expiry_cutoff {
                if let Some((old_key, _)) = self.order.pop_front()
                    && self.seen.remove(&old_key).is_some()
                {
                    self.decrement_caller(old_key.0);
                }
            } else {
                break;
            }
        }
    }

    fn prune_all_expired(&mut self, expiry_cutoff: i64) {
        let mut retained_order = VecDeque::with_capacity(self.order.len());
        while let Some((k, ts)) = self.order.pop_front() {
            if ts < expiry_cutoff {
                if self.seen.remove(&k).is_some() {
                    self.decrement_caller(k.0);
                }
            } else if self.seen.contains_key(&k) {
                retained_order.push_back((k, ts));
            }
        }
        self.order = retained_order;
    }
}

impl NonceCache {
    pub(super) fn new(max_global: usize, max_per_caller: usize) -> Self {
        Self {
            max_global: max_global.max(1),
            max_per_caller: max_per_caller.max(1),
            inner: Mutex::new(NonceCacheInner {
                seen: HashMap::new(),
                per_caller: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub(super) fn check_and_insert(
        &self,
        pubkey: [u8; 32],
        nonce: String,
        now_unix: i64,
    ) -> Result<()> {
        let mut guard = self.inner.lock().expect("nonce cache lock poisoned");
        let expiry_cutoff = now_unix.saturating_sub(MAX_REQUEST_CLOCK_SKEW_SECS * 2 + 30);
        guard.prune_front_expired(expiry_cutoff);

        let key = (pubkey, nonce);
        if guard.seen.contains_key(&key) {
            return Err(RegistryError::Unauthorized(
                "replayed request auth nonce".to_owned(),
            ));
        }

        let caller_count = guard.per_caller.get(&pubkey).copied().unwrap_or(0);
        if caller_count >= self.max_per_caller || guard.seen.len() >= self.max_global {
            // Sweep any out-of-order expired entries before failing closed.
            guard.prune_all_expired(expiry_cutoff);
            let caller_count = guard.per_caller.get(&pubkey).copied().unwrap_or(0);
            if caller_count >= self.max_per_caller {
                return Err(RegistryError::ServiceUnavailable(
                    "per-caller request nonce quota exhausted; retry shortly".to_owned(),
                ));
            }
            if guard.seen.len() >= self.max_global {
                return Err(RegistryError::ServiceUnavailable(
                    "request nonce cache full; retry shortly".to_owned(),
                ));
            }
        }

        guard.seen.insert(key.clone(), now_unix);
        *guard.per_caller.entry(pubkey).or_insert(0) += 1;
        guard.order.push_back((key, now_unix));
        Ok(())
    }
}

/// Sliding-window per-IP and global rate limiter for `POST /v2/pens` Genesis submissions.
pub(super) struct GenesisRateLimiter {
    window_secs: i64,
    max_per_ip: usize,
    max_global: usize,
    inner: Mutex<GenesisRateState>,
}

struct GenesisRateState {
    global: VecDeque<i64>,
    per_ip: HashMap<IpAddr, VecDeque<i64>>,
}

impl GenesisRateLimiter {
    pub(super) fn new(window_secs: i64, max_per_ip: usize, max_global: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_per_ip,
            max_global,
            inner: Mutex::new(GenesisRateState {
                global: VecDeque::new(),
                per_ip: HashMap::new(),
            }),
        }
    }

    pub(super) fn check_and_record(&self, ip: IpAddr, now_unix: i64) -> Result<()> {
        if self.max_per_ip == 0 && self.max_global == 0 {
            return Ok(());
        }
        let ip = normalize_rate_limit_ip(ip);
        let mut guard = self.inner.lock().expect("genesis rate limiter lock poisoned");
        let cutoff = now_unix.saturating_sub(self.window_secs);

        while let Some(&ts) = guard.global.front() {
            if ts <= cutoff {
                guard.global.pop_front();
            } else {
                break;
            }
        }
        if self.max_global > 0 && guard.global.len() >= self.max_global {
            return Err(RegistryError::TooManyRequests(
                "global Genesis creation rate limit exceeded; retry later".to_owned(),
            ));
        }

        if self.max_per_ip > 0 {
            // Bound tracked IP map size by periodically pruning idle IP buckets.
            if guard.per_ip.len() > 4_096 {
                guard.per_ip.retain(|_, q| {
                    while let Some(&ts) = q.front() {
                        if ts <= cutoff {
                            q.pop_front();
                        } else {
                            break;
                        }
                    }
                    !q.is_empty()
                });
            }
            let ip_q = guard.per_ip.entry(ip).or_default();
            while let Some(&ts) = ip_q.front() {
                if ts <= cutoff {
                    ip_q.pop_front();
                } else {
                    break;
                }
            }
            if ip_q.len() >= self.max_per_ip {
                return Err(RegistryError::TooManyRequests(
                    "per-IP Genesis creation rate limit exceeded; retry later".to_owned(),
                ));
            }
            ip_q.push_back(now_unix);
        }

        if self.max_global > 0 {
            guard.global.push_back(now_unix);
        }
        Ok(())
    }
}

/// Hard upper bound on simultaneously tracked keys in each map (`per_ip` and `per_invite`)
/// of [`InviteBundleRateLimiter`] so a single-window flood of random `invite_id`s or IPv6
/// `/64` prefixes cannot cause unbounded memory growth (`85a-L1`).
pub(super) const MAX_TRACKED_ENTRIES: usize = 16_384;

/// Sliding-window per-IP (`/32` IPv4, `/64` IPv6) and per-`invite_id` rate limiter
/// for public `POST /v2/invites/{invite_id}/bundle` fetches (`#4369` #2, `85a-L1`).
pub(super) struct InviteBundleRateLimiter {
    window_secs: i64,
    max_per_ip: usize,
    max_per_invite: usize,
    max_entries: usize,
    inner: Mutex<InviteBundleRateState>,
}

struct InviteBundleRateState {
    per_ip: HashMap<IpAddr, VecDeque<i64>>,
    per_invite: HashMap<InviteId, VecDeque<i64>>,
}

fn prune_expired_buckets<K>(map: &mut HashMap<K, VecDeque<i64>>, cutoff: i64) {
    map.retain(|_, q| {
        while let Some(&ts) = q.front() {
            if ts <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        !q.is_empty()
    });
}

impl InviteBundleRateLimiter {
    pub(super) fn new(window_secs: i64, max_per_ip: usize, max_per_invite: usize) -> Self {
        Self::with_max_entries(window_secs, max_per_ip, max_per_invite, MAX_TRACKED_ENTRIES)
    }

    pub(super) fn with_max_entries(
        window_secs: i64,
        max_per_ip: usize,
        max_per_invite: usize,
        max_entries: usize,
    ) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_per_ip,
            max_per_invite,
            max_entries: max_entries.max(1),
            inner: Mutex::new(InviteBundleRateState {
                per_ip: HashMap::new(),
                per_invite: HashMap::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn tracked_counts(&self) -> (usize, usize) {
        let guard = self
            .inner
            .lock()
            .expect("invite bundle rate limiter lock poisoned");
        (guard.per_ip.len(), guard.per_invite.len())
    }

    pub(super) fn check_and_record(
        &self,
        ip: IpAddr,
        invite_id: Option<InviteId>,
        now_unix: i64,
    ) -> Result<()> {
        if self.max_per_ip == 0 && self.max_per_invite == 0 {
            return Ok(());
        }
        let ip = normalize_rate_limit_ip(ip);
        let mut guard = self
            .inner
            .lock()
            .expect("invite bundle rate limiter lock poisoned");
        let cutoff = now_unix.saturating_sub(self.window_secs);

        if self.max_per_ip > 0 {
            if let Some(ip_q) = guard.per_ip.get_mut(&ip) {
                while let Some(&ts) = ip_q.front() {
                    if ts <= cutoff {
                        ip_q.pop_front();
                    } else {
                        break;
                    }
                }
                if ip_q.len() >= self.max_per_ip {
                    return Err(RegistryError::TooManyRequests(
                        "per-IP invite bundle fetch rate limit exceeded; retry later".to_owned(),
                    ));
                }
            } else if guard.per_ip.len() >= self.max_entries {
                prune_expired_buckets(&mut guard.per_ip, cutoff);
                if guard.per_ip.len() >= self.max_entries {
                    return Err(RegistryError::TooManyRequests(
                        "invite bundle IP rate limiter capacity reached; retry later".to_owned(),
                    ));
                }
            } else if guard.per_ip.len() > 4_096 {
                prune_expired_buckets(&mut guard.per_ip, cutoff);
            }
        }

        if self.max_per_invite > 0
            && let Some(iid) = invite_id
        {
            if let Some(id_q) = guard.per_invite.get_mut(&iid) {
                while let Some(&ts) = id_q.front() {
                    if ts <= cutoff {
                        id_q.pop_front();
                    } else {
                        break;
                    }
                }
                if id_q.len() >= self.max_per_invite {
                    return Err(RegistryError::TooManyRequests(
                        "per-invite bundle fetch attempt limit exceeded; retry later".to_owned(),
                    ));
                }
            } else if guard.per_invite.len() >= self.max_entries {
                prune_expired_buckets(&mut guard.per_invite, cutoff);
                if guard.per_invite.len() >= self.max_entries {
                    return Err(RegistryError::TooManyRequests(
                        "invite bundle rate limiter capacity reached; retry later".to_owned(),
                    ));
                }
            } else if guard.per_invite.len() > 4_096 {
                prune_expired_buckets(&mut guard.per_invite, cutoff);
            }
        }

        if self.max_per_ip > 0 {
            guard.per_ip.entry(ip).or_default().push_back(now_unix);
        }
        if self.max_per_invite > 0
            && let Some(iid) = invite_id
        {
            guard.per_invite.entry(iid).or_default().push_back(now_unix);
        }
        Ok(())
    }
}

/// Optional peer IP extracted from `ConnectInfo<SocketAddr>` (defaults to `0.0.0.0` in tests
/// mounted without `into_make_service_with_connect_info`).
pub(super) struct PeerIp(pub(super) IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for PeerIp {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<PublicConnectInfo>>()
            .map(|ci| ci.0.0.ip())
            .or_else(|| {
                parts
                    .extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|ci| ci.0.ip())
            })
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        Ok(Self(ip))
    }
}
