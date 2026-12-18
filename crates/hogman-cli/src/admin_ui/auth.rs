//! Pairing-code authentication, Bearer session store, and HTTP/WebSocket origin/host checks.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use data_encoding::{BASE32_NOPAD, BASE64};
use http::{HeaderName, Request, header};
use hyper::body::Incoming;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

use super::{AdminUiError, MAX_CONCURRENT_SESSIONS, MAX_GLOBAL_PAIRING_FAILURES};

/// RFC 6455 §1.3 WebSocket GUID for `Sec-WebSocket-Accept`.
const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Non-standard `Sec-Fetch-Site` header name.
pub(super) const HEADER_SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Non-standard `Sec-Fetch-Dest` header name.
pub(super) const HEADER_SEC_FETCH_DEST: HeaderName = HeaderName::from_static("sec-fetch-dest");

/// Non-standard `Sec-Fetch-Mode` header name.
pub(super) const HEADER_SEC_FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");

/// Pairing code status returned by [`PairingCodeManager::verify_and_consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PairingVerifyResult {
    Valid,
    Invalid { remaining_attempts: u32 },
    LockedOutInvalidated,
    ExpiredOrConsumed,
}

struct PairingInner {
    /// Canonical 16-char Base32 pairing code (80 bits of CSPRNG entropy >= 64 bits).
    active_code: Option<Zeroizing<String>>,
    issued_at: Instant,
    ttl: Duration,
    failed_attempts: u32,
    locked_out: bool,
    generation: u64,
}

/// Thread-safe global pairing-code manager enforcing:
/// - `>= 64`-bit CSPRNG entropy (80 bits formatted as `XXXX-XXXX-XXXX-XXXX`)
/// - single-use + 120 s TTL
/// - max 5 global failed attempts across all connections → immediate invalidation
/// - constant-time comparison (`subtle::ConstantTimeEq`)
pub(super) struct PairingCodeManager {
    inner: Mutex<PairingInner>,
}

impl PairingCodeManager {
    pub(super) fn new(ttl: Duration) -> Result<(Self, Zeroizing<String>), AdminUiError> {
        let code = generate_pairing_code_80bit()?;
        let display = format_pairing_code(&code);
        let mgr = Self {
            inner: Mutex::new(PairingInner {
                active_code: Some(code),
                issued_at: Instant::now(),
                ttl,
                failed_attempts: 0,
                locked_out: false,
                generation: 1,
            }),
        };
        Ok((mgr, display))
    }

    pub(super) fn regenerate(&self) -> Result<Zeroizing<String>, AdminUiError> {
        let code = generate_pairing_code_80bit()?;
        let display = format_pairing_code(&code);
        let mut guard = self.inner.lock().expect("pairing lock poisoned");
        guard.active_code = Some(code);
        guard.issued_at = Instant::now();
        guard.failed_attempts = 0;
        guard.locked_out = false;
        guard.generation = guard.generation.saturating_add(1);
        Ok(display)
    }

    pub(super) fn is_locked_out(&self) -> bool {
        self.inner.lock().expect("pairing lock poisoned").locked_out
    }

    pub(super) fn has_active_code(&self) -> bool {
        let guard = self.inner.lock().expect("pairing lock poisoned");
        guard.active_code.is_some() && guard.issued_at.elapsed() <= guard.ttl && !guard.locked_out
    }

    pub(super) fn verify_and_consume(&self, presented: &str) -> PairingVerifyResult {
        let normalized = normalize_pairing_code(presented);
        let mut guard = self.inner.lock().expect("pairing lock poisoned");

        if guard.locked_out {
            return PairingVerifyResult::LockedOutInvalidated;
        }

        let Some(active) = guard.active_code.as_ref() else {
            return PairingVerifyResult::ExpiredOrConsumed;
        };

        if guard.issued_at.elapsed() > guard.ttl {
            guard.active_code = None;
            return PairingVerifyResult::ExpiredOrConsumed;
        }

        let matched = normalized.len() == active.len()
            && bool::from(normalized.as_bytes().ct_eq(active.as_bytes()));

        if matched {
            // Single-use: consume immediately.
            guard.active_code = None;
            guard.failed_attempts = 0;
            PairingVerifyResult::Valid
        } else {
            guard.failed_attempts = guard.failed_attempts.saturating_add(1);
            if guard.failed_attempts >= MAX_GLOBAL_PAIRING_FAILURES {
                // Immediately invalidate active code & require forced regeneration.
                guard.active_code = None;
                guard.locked_out = true;
                PairingVerifyResult::LockedOutInvalidated
            } else {
                PairingVerifyResult::Invalid {
                    remaining_attempts: MAX_GLOBAL_PAIRING_FAILURES - guard.failed_attempts,
                }
            }
        }
    }
}

struct SessionEntry {
    created_at: Instant,
    last_active_at: Instant,
    issued_logout_epoch: u64,
}

impl SessionEntry {
    fn is_alive(
        &self,
        now: Instant,
        current_logout_epoch: u64,
        idle_ttl: Duration,
        absolute_ttl: Duration,
    ) -> bool {
        if current_logout_epoch > self.issued_logout_epoch {
            return false;
        }
        if now.saturating_duration_since(self.created_at) >= absolute_ttl {
            return false;
        }
        if now.saturating_duration_since(self.last_active_at) >= idle_ttl {
            return false;
        }
        true
    }

    fn effective_expiry(&self, idle_ttl: Duration, absolute_ttl: Duration) -> Instant {
        let abs_exp = self.created_at + absolute_ttl;
        let idle_exp = self.last_active_at + idle_ttl;
        abs_exp.min(idle_exp)
    }
}

/// Stores active 256-bit Bearer tokens (keyed by BLAKE3 hash of raw token bytes,
/// verified in constant time, enforcing a 2h sliding idle TTL, 12h hard absolute cap,
/// max 4 concurrent sessions evicting oldest, cross-process `admin_logout_epoch`, and
/// revocation watch channel so active WebSockets terminate immediately on logout, `#4423`).
pub(super) struct SessionStore {
    idle_ttl: Duration,
    absolute_ttl: Duration,
    tokens: Mutex<HashMap<[u8; 32], SessionEntry>>,
    revocation_tx: watch::Sender<u64>,
}

impl SessionStore {
    pub(super) fn new(idle_ttl: Duration, absolute_ttl: Duration) -> Self {
        let (revocation_tx, _rx) = watch::channel(0u64);
        Self {
            idle_ttl,
            absolute_ttl,
            tokens: Mutex::new(HashMap::new()),
            revocation_tx,
        }
    }

    pub(super) fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocation_tx.subscribe()
    }

    pub(super) fn issue_session(
        &self,
        current_logout_epoch: u64,
    ) -> Result<Zeroizing<String>, AdminUiError> {
        let mut raw = [0u8; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| AdminUiError::Entropy)?;
        let token_hex = Zeroizing::new(hex::encode(raw));
        let digest_key = *blake3::hash(token_hex.as_bytes()).as_bytes();
        raw.zeroize();

        let now = Instant::now();
        let evicted = {
            let mut guard = self.tokens.lock().expect("session store lock poisoned");
            guard.retain(|_, entry| {
                entry.is_alive(now, current_logout_epoch, self.idle_ttl, self.absolute_ttl)
            });
            let mut evicted = false;
            while guard.len() >= MAX_CONCURRENT_SESSIONS {
                let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.created_at)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                guard.remove(&oldest_key);
                evicted = true;
            }
            guard.insert(
                digest_key,
                SessionEntry {
                    created_at: now,
                    last_active_at: now,
                    issued_logout_epoch: current_logout_epoch,
                },
            );
            evicted
        };
        if evicted {
            self.revocation_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(token_hex)
    }

    pub(super) fn prune_expired(&self, current_logout_epoch: u64) {
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("session store lock poisoned");
        guard.retain(|_, entry| {
            entry.is_alive(now, current_logout_epoch, self.idle_ttl, self.absolute_ttl)
        });
    }

    pub(super) fn validate_hash(
        &self,
        presented_hash: &[u8; 32],
        current_logout_epoch: u64,
        touch_idle: bool,
    ) -> Option<Instant> {
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("session store lock poisoned");
        guard.retain(|_, entry| {
            entry.is_alive(now, current_logout_epoch, self.idle_ttl, self.absolute_ttl)
        });
        let mut found = subtle::Choice::from(0u8);
        let mut matched_key: Option<[u8; 32]> = None;
        for stored_hash in guard.keys() {
            let eq = stored_hash.ct_eq(presented_hash);
            if bool::from(eq) {
                matched_key = Some(*stored_hash);
            }
            found |= eq;
        }
        if bool::from(found)
            && let Some(key) = matched_key
            && let Some(entry) = guard.get_mut(&key)
        {
            if touch_idle {
                entry.last_active_at = now;
            }
            return Some(entry.effective_expiry(self.idle_ttl, self.absolute_ttl));
        }
        None
    }

    pub(super) fn validate_session(
        &self,
        presented_token: &str,
        current_logout_epoch: u64,
        touch_idle: bool,
    ) -> Option<([u8; 32], Instant)> {
        if presented_token.len() != 64 {
            return None;
        }
        let presented_hash = *blake3::hash(presented_token.as_bytes()).as_bytes();
        self.validate_hash(&presented_hash, current_logout_epoch, touch_idle)
            .map(|expires_at| (presented_hash, expires_at))
    }

    pub(super) fn revoke(&self, presented_token: &str) {
        if presented_token.len() != 64 {
            return;
        }
        let presented_hash = *blake3::hash(presented_token.as_bytes()).as_bytes();
        let removed = {
            let mut guard = self.tokens.lock().expect("session store lock poisoned");
            guard.remove(&presented_hash).is_some()
        };
        if removed {
            self.revocation_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    pub(super) fn invalidate_all(&self) {
        let had_any = {
            let mut guard = self.tokens.lock().expect("session store lock poisoned");
            let non_empty = !guard.is_empty();
            guard.clear();
            non_empty
        };
        if had_any {
            self.revocation_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }
}

fn generate_pairing_code_80bit() -> Result<Zeroizing<String>, AdminUiError> {
    let mut raw = [0u8; 10]; // 80 bits (>= 64 bits) -> exact 16 Base32 chars
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| AdminUiError::Entropy)?;
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&raw));
    raw.zeroize();
    Ok(encoded)
}

fn format_pairing_code(canonical: &str) -> Zeroizing<String> {
    let mut formatted = String::with_capacity(canonical.len() + 3);
    for (idx, ch) in canonical.chars().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            formatted.push('-');
        }
        formatted.push(ch);
    }
    Zeroizing::new(formatted)
}

pub(super) fn normalize_pairing_code(input: &str) -> Zeroizing<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    Zeroizing::new(cleaned)
}

pub(super) fn verify_exact_host(req: &Request<Incoming>, expected_host: &str) -> bool {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(first) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    first.to_str().is_ok_and(|h| h == expected_host)
}

pub(super) fn verify_same_origin_browser_headers(
    req: &Request<Incoming>,
    expected_origin: &str,
) -> bool {
    let sec_fetch_ok = req
        .headers()
        .get(&HEADER_SEC_FETCH_SITE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "same-origin");
    let origin_ok = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == expected_origin);
    sec_fetch_ok && origin_ok
}

/// Validates browser headers specifically for the one-shot `POST /pair` form auto-launch endpoint.
///
/// Permits `Origin: null` (emitted by `file://` form POSTs) or exact `expected_origin`, while
/// rejecting any third-party `Origin`, missing `Origin`, or non-document/non-navigate Fetch Metadata.
pub(super) fn verify_pair_form_headers(req: &Request<Incoming>, expected_origin: &str) -> bool {
    let origin_ok = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "null" || v == expected_origin);
    if !origin_ok {
        return false;
    }
    if let Some(dest) = req
        .headers()
        .get(&HEADER_SEC_FETCH_DEST)
        .and_then(|v| v.to_str().ok())
        && dest != "document"
    {
        return false;
    }
    if let Some(mode) = req
        .headers()
        .get(&HEADER_SEC_FETCH_MODE)
        .and_then(|v| v.to_str().ok())
        && mode != "navigate"
    {
        return false;
    }
    true
}

pub(super) fn extract_bearer_token(req: &Request<Incoming>) -> Option<&str> {
    let val = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = val.split_ascii_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    Some(token)
}

pub(super) fn compute_ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_ACCEPT_GUID.len());
    input.extend_from_slice(client_key.as_bytes());
    input.extend_from_slice(WS_ACCEPT_GUID);
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64.encode(hash.as_ref())
}
