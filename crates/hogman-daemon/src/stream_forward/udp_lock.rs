//! Local loopback UDP reply-address lock and bounded negative UID verification cache
//! for [`super::StreamUdpTunnel`] (`#4322 #6`, `#4324`).

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

/// Default idle timeout before the UDP reply-address lock releases for a new verified
/// same-UID local client (`#4322 #6`).
pub const DEFAULT_UDP_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// TTL for negatively cached local UDP senders that failed UID verification (`#4324`).
pub const UDP_UID_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Maximum number of negatively cached unverified UDP `SocketAddr` entries (`#4324`).
pub const UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES: usize = 256;

/// Decision returned by [`UdpReplyLock::check_sender`] before forwarding a local UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpLockCheck {
    /// Sender matches the active locked client address (already UID-verified).
    AcceptLocked,
    /// No active lock (or idle timeout elapsed / first packet for explicit client):
    /// caller MUST verify peer UID via `verify_loopback_udp_peer_uid` before calling
    /// [`UdpReplyLock::commit_verified_sender`].
    RequiresUidVerification,
    /// Sender does not match the currently locked active client (or explicit `client_addr`);
    /// MUST drop datagram and never overwrite the reply target.
    DropLocked { locked: SocketAddr },
}

/// Reply-address lock for the local UDP stream forwarder (`#4322 #6`).
///
/// Prevents a second local process/port from hijacking inbound server replies by
/// locking onto the first verified same-UID client address (or an explicit `client_addr`)
/// and rejecting packets from other source ports until `idle_timeout` elapses.
#[derive(Debug, Clone)]
pub struct UdpReplyLock {
    explicit_client: Option<SocketAddr>,
    pinned_client: Option<SocketAddr>,
    last_activity: Option<Instant>,
    idle_timeout: Duration,
}

impl UdpReplyLock {
    /// Creates a new [`UdpReplyLock`].
    pub fn new(explicit_client: Option<SocketAddr>, idle_timeout: Duration) -> Self {
        Self {
            explicit_client,
            pinned_client: None,
            last_activity: None,
            idle_timeout,
        }
    }

    /// Explicitly clears `pinned_client` once `idle_timeout` has elapsed so server->client
    /// datagrams can NEVER be routed to a stale/expired address (`#4324`).
    fn expire_if_idle(&mut self, now: Instant) {
        if let Some(last) = self.last_activity
            && now.saturating_duration_since(last) >= self.idle_timeout
        {
            self.pinned_client = None;
            self.last_activity = None;
        }
    }

    /// Evaluates an incoming datagram from `src` at timestamp `now`.
    pub fn check_sender(&mut self, src: SocketAddr, now: Instant) -> UdpLockCheck {
        self.expire_if_idle(now);

        if let Some(expected) = self.explicit_client {
            if src != expected {
                return UdpLockCheck::DropLocked { locked: expected };
            }
            if self.pinned_client == Some(expected) {
                self.last_activity = Some(now);
                return UdpLockCheck::AcceptLocked;
            }
            return UdpLockCheck::RequiresUidVerification;
        }

        if let Some(pinned) = self.pinned_client {
            if src == pinned {
                self.last_activity = Some(now);
                return UdpLockCheck::AcceptLocked;
            }
            return UdpLockCheck::DropLocked { locked: pinned };
        }

        UdpLockCheck::RequiresUidVerification
    }

    /// Commits `src` as the locked reply target AFTER `verify_loopback_udp_peer_uid` succeeded.
    pub fn commit_verified_sender(&mut self, src: SocketAddr, now: Instant) {
        self.pinned_client = Some(src);
        self.last_activity = Some(now);
    }

    /// Returns the active verified reply address at `now`, explicitly clearing expired state
    /// and returning `None` when idle or unverified (`#4324`).
    pub fn active_reply_addr(&mut self, now: Instant) -> Option<SocketAddr> {
        self.expire_if_idle(now);
        self.pinned_client
    }

    /// Returns the currently verified locked reply destination without mutating, or `None`
    /// if no sender has passed UID verification (or after idle expiry cleared the lock).
    pub fn reply_target(&self) -> Option<SocketAddr> {
        self.pinned_client
    }
}

/// Bounded TTL negative cache for failed local UDP peer UID verifications (`#4324`).
///
/// Prevents an unprivileged local process flooding UDP datagrams from forcing `sysctl` /
/// `/proc/net/udp` lookups on every packet.
#[derive(Debug, Clone)]
pub struct UdpNegativeUidCache {
    entries: HashMap<SocketAddr, Instant>,
    ttl: Duration,
    max_entries: usize,
}

impl UdpNegativeUidCache {
    /// Creates a new negative UID-verification cache with the given `ttl` and `max_entries` cap.
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    /// Returns `true` iff `addr` is negatively cached and still within `ttl`.
    pub fn is_negatively_cached(&mut self, addr: SocketAddr, now: Instant) -> bool {
        if let Some(&failed_at) = self.entries.get(&addr) {
            if now.saturating_duration_since(failed_at) < self.ttl {
                return true;
            }
            self.entries.remove(&addr);
        }
        false
    }

    /// Records a failed UID verification for `addr` at `now`, reaping expired entries and
    /// evicting the oldest entry if the cache has reached `max_entries`.
    pub fn record_failure(&mut self, addr: SocketAddr, now: Instant) {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&addr) {
            let ttl = self.ttl;
            self.entries
                .retain(|_, &mut t| now.saturating_duration_since(t) < ttl);
            if self.entries.len() >= self.max_entries
                && let Some((&oldest_addr, _)) = self.entries.iter().min_by_key(|(_, t)| **t)
            {
                self.entries.remove(&oldest_addr);
            }
        }
        self.entries.insert(addr, now);
    }

    /// Removes `addr` from the negative cache.
    pub fn clear(&mut self, addr: SocketAddr) {
        self.entries.remove(&addr);
    }

    /// Returns the number of currently stored negative cache entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Evaluates an inbound local UDP sender against `reply_lock`, `neg_cache`, and an async
/// UID verifier, returning `Ok(())` when authorized or `Err(reason)` when dropped.
pub(super) async fn authorize_udp_sender_with_verifier<F, Fut>(
    reply_lock: &RwLock<UdpReplyLock>,
    neg_cache: &mut UdpNegativeUidCache,
    src: SocketAddr,
    now: Instant,
    verifier: F,
) -> std::result::Result<(), Cow<'static, str>>
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), String>>,
{
    let check = reply_lock.write().await.check_sender(src, now);
    match check {
        UdpLockCheck::AcceptLocked => Ok(()),
        UdpLockCheck::DropLocked { .. } => Err(Cow::Borrowed("non-locked sender")),
        UdpLockCheck::RequiresUidVerification => {
            if neg_cache.is_negatively_cached(src, now) {
                return Err(Cow::Borrowed("negatively cached unverified sender"));
            }
            if let Err(err) = verifier(src).await {
                neg_cache.record_failure(src, now);
                return Err(Cow::Owned(err));
            }
            neg_cache.clear(src);
            reply_lock.write().await.commit_verified_sender(src, now);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn udp_reply_lock_prevents_hijack_while_active_and_re_verifies_after_idle_timeout() {
        let idle = Duration::from_secs(30);
        let mut lock = UdpReplyLock::new(None, idle);
        let client_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 40001));
        let hijacker_b = SocketAddr::from((Ipv4Addr::LOCALHOST, 40002));
        let t0 = Instant::now();

        assert_eq!(
            lock.check_sender(client_a, t0),
            UdpLockCheck::RequiresUidVerification
        );
        assert_eq!(lock.reply_target(), None);

        lock.commit_verified_sender(client_a, t0);
        assert_eq!(lock.reply_target(), Some(client_a));
        assert_eq!(
            lock.check_sender(client_a, t0 + Duration::from_secs(5)),
            UdpLockCheck::AcceptLocked
        );

        assert_eq!(
            lock.check_sender(hijacker_b, t0 + Duration::from_secs(10)),
            UdpLockCheck::DropLocked { locked: client_a }
        );
        assert_eq!(lock.reply_target(), Some(client_a));

        assert_eq!(lock.active_reply_addr(t0 + Duration::from_secs(36)), None);
        assert_eq!(lock.reply_target(), None);
        assert_eq!(
            lock.check_sender(hijacker_b, t0 + Duration::from_secs(36)),
            UdpLockCheck::RequiresUidVerification
        );
        assert_eq!(lock.active_reply_addr(t0 + Duration::from_secs(36)), None);

        let mut explicit_lock = UdpReplyLock::new(Some(client_a), idle);
        assert_eq!(
            explicit_lock.active_reply_addr(t0),
            None,
            "unverified explicit client_addr must not receive server->client replies"
        );
        assert_eq!(
            explicit_lock.check_sender(hijacker_b, t0 + Duration::from_secs(120)),
            UdpLockCheck::DropLocked { locked: client_a }
        );
        assert_eq!(
            explicit_lock.check_sender(client_a, t0),
            UdpLockCheck::RequiresUidVerification
        );
        explicit_lock.commit_verified_sender(client_a, t0);
        assert_eq!(
            explicit_lock.active_reply_addr(t0 + Duration::from_secs(5)),
            Some(client_a)
        );
        assert_eq!(
            explicit_lock.active_reply_addr(t0 + Duration::from_secs(35)),
            None
        );
        assert_eq!(explicit_lock.reply_target(), None);
    }

    #[tokio::test]
    async fn negative_uid_cache_throttles_repeated_unverified_udp_flood_and_bounds_entries() {
        let reply_lock = RwLock::new(UdpReplyLock::new(None, Duration::from_secs(30)));
        let mut neg_cache = UdpNegativeUidCache::new(
            UDP_UID_NEGATIVE_CACHE_TTL,
            UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
        );
        let attacker = SocketAddr::from((Ipv4Addr::LOCALHOST, 55555));
        let verifier_calls = Arc::new(AtomicUsize::new(0));
        let t0 = Instant::now();

        for i in 0..50u64 {
            let calls = Arc::clone(&verifier_calls);
            let res = authorize_udp_sender_with_verifier(
                &reply_lock,
                &mut neg_cache,
                attacker,
                t0 + Duration::from_millis(i * 10),
                move |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err("UID mismatch".to_owned())
                },
            )
            .await;
            assert!(res.is_err());
        }
        assert_eq!(
            verifier_calls.load(Ordering::SeqCst),
            1,
            "negative UID cache MUST prevent repeated sysctl/UID checks during 5s TTL"
        );
        assert_eq!(reply_lock.write().await.active_reply_addr(t0), None);

        let calls = Arc::clone(&verifier_calls);
        assert!(
            authorize_udp_sender_with_verifier(
                &reply_lock,
                &mut neg_cache,
                attacker,
                t0 + Duration::from_secs(6),
                move |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err("UID mismatch".to_owned())
                },
            )
            .await
            .is_err()
        );
        assert_eq!(verifier_calls.load(Ordering::SeqCst), 2);

        for port in 20_000u16..20_400u16 {
            let src = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            neg_cache.record_failure(src, t0 + Duration::from_secs(7));
        }
        assert!(
            neg_cache.len() <= UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
            "negative UID cache size {} exceeded cap {}",
            neg_cache.len(),
            UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES
        );
    }
}
