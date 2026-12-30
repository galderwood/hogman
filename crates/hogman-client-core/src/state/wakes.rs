//! Dedicated `0600` per-pen wake store, consent/pinning state machine, atomic
//! cross-process slot reservation, circuit breaker with single half-open probe,
//! and revoked-bot / lifecycle wipe helpers (Design v2.1 §4, §6, §7, §9).
//!
//! Storage path: `<state_dir>/pens/<group_id_hex>/wakes.json` (`0600`, `O_NOFOLLOW`,
//! synchronized via `<state_dir>/.state.lock`).
//!
//! Security invariants:
//! - Secret-bearing types (`WakeHookSecrets`, `WakeBindingRecord`, `PenWakesFile`,
//!   `LocalManualWakeInput`, `WakeReservation`) derive/implement `Zeroize` + `Drop` +
//!   `ZeroizeOnDrop` and manually redact `Debug` so raw URLs, paths/queries, headers,
//!   and static bodies are never formatted.
//! - Every newly received peer `SignedWakeConfig` enters `PendingConsent` (never auto-fires).
//! - Every stored wake binding has a bounded expiry (`expires_at_unix = Some(...)`),
//!   defaulting omitted expiry to `now_unix + 365 days` (`MAX_WAKE_CONFIG_TTL_SECS`).
//! - `ingest_signed_wake_config_atomic` holds ONE exclusive `.state.lock` and persists
//!   `wakes.json` strictly BEFORE `replay.json`.
//! - `reserve_wake_slot_atomic` reloads `client_state.json` under `.state.lock`, refuses
//!   unless `rec.status == PenLifecycleStatus::Active`, reserves the cooldown/daily/half-open
//!   slot, persists `wakes.json`, and releases `.state.lock` before any network I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use hogman_dag::pobox::{
    MAX_WAKE_CONFIG_TTL_SECS, POBOX_ID_LEN, SignedWakeConfig, WAKE_MAX_PER_DAY_MAX,
    WAKE_MAX_PER_DAY_MIN, WAKE_MIN_INTERVAL_MAX_SECS, WAKE_MIN_INTERVAL_MIN_SECS, WakeAction,
    compute_wake_path_fp, validate_wake_accept, validate_wake_authorization,
    validate_wake_static_body,
};
use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId};
use hogman_net::validate_webhook_url;

use crate::{CliError, Result};

/// Minimum clamped `Retry-After` backoff on HTTP `429` (`60 s`).
pub const WAKE_RETRY_AFTER_MIN_SECS: u64 = 60;

/// Maximum clamped `Retry-After` backoff on HTTP `429` (`3600 s`).
pub const WAKE_RETRY_AFTER_MAX_SECS: u64 = 3_600;

/// Default `Retry-After` backoff when HTTP `429` omits or uses a non-integer header (`120 s`).
pub const WAKE_RETRY_AFTER_DEFAULT_SECS: u64 = 120;

/// Closed, secret-free error taxonomy for outbound wake POSTs (`D-56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeErrorClass {
    DnsBlocked,
    DnsFailed,
    ConnectTimeout,
    TlsError,
    RequestTimeout,
    RedirectBlocked,
    TransportError,
}

impl WakeErrorClass {
    /// Returns the stable `snake_case` telemetry/status string for this error class.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsBlocked => "dns_blocked",
            Self::DnsFailed => "dns_failed",
            Self::ConnectTimeout => "connect_timeout",
            Self::TlsError => "tls_error",
            Self::RequestTimeout => "request_timeout",
            Self::RedirectBlocked => "redirect_blocked",
            Self::TransportError => "transport_error",
        }
    }
}

/// Secret-free outcome of a single outbound wake HTTPS POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WakeHttpOutcome {
    HttpStatus {
        status: u16,
        retry_after_secs: Option<u64>,
        latency_ms: u64,
    },
    Error {
        class: WakeErrorClass,
        latency_ms: u64,
    },
}

impl WakeHttpOutcome {
    /// Returns elapsed execution time in milliseconds.
    pub const fn latency_ms(&self) -> u64 {
        match *self {
            Self::HttpStatus { latency_ms, .. } | Self::Error { latency_ms, .. } => latency_ms,
        }
    }

    /// Returns `true` strictly for HTTP `2xx` responses.
    pub const fn is_success(&self) -> bool {
        matches!(*self, Self::HttpStatus { status, .. } if status >= 200 && status <= 299)
    }
}

use super::fs_security::{
    acquire_state_lock_exclusive, acquire_state_lock_shared, atomic_write_private,
    read_private_file_bounded_readonly, wipe_and_remove_private_file,
};
use super::pobox::{PoboxReplayCache, replay_path};
use super::storage::read_persisted_pens;
use super::types::PenLifecycleStatus;

/// Current on-disk schema version for `<state_dir>/pens/<gid>/wakes.json`.
pub const WAKES_FILE_VERSION: u16 = 1;

/// Maximum permitted byte size of `<state_dir>/pens/<gid>/wakes.json` (`1 MiB`).
pub const MAX_WAKES_FILE_BYTES: usize = 1024 * 1024;

/// Maximum number of per-bot wake bindings permitted in one pen's `wakes.json`.
pub const MAX_WAKE_BINDINGS_PER_PEN: usize = 256;

/// Maximum number of secret-free `published_wakers` audit entries per pen.
pub const MAX_PUBLISHED_WAKERS_PER_PEN: usize = 256;

/// Consecutive non-429 `4xx` responses required to trip the circuit breaker.
pub const WAKE_CIRCUIT_BREAKER_4XX_THRESHOLD: u32 = 3;

/// Consecutive `5xx` or transport/`WakeErrorClass` failures required to trip the circuit breaker.
pub const WAKE_CIRCUIT_BREAKER_TRANSIENT_THRESHOLD: u32 = 10;

/// Returns `<root_dir>/pens/<group_id_hex>/wakes.json`.
pub fn pen_wakes_file_path(root_dir: &Path, group_id: &GroupId) -> PathBuf {
    root_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("wakes.json")
}

mod utf8_bytes_serde {
    use super::*;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| serde::ser::Error::custom("wake static_body is not valid UTF-8"))?;
        serializer.serialize_str(text)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(s.into_bytes())
    }
}

/// Secret webhook URL, optional headers, and static JSON body stored inside `0600` `wakes.json`.
///
/// `Debug` is manually redacted and all buffers are zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeHookSecrets {
    pub target_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<String>,
    #[serde(with = "utf8_bytes_serde")]
    pub static_body: Vec<u8>,
}

impl fmt::Debug for WakeHookSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakeHookSecrets")
            .field("target_url_len", &self.target_url.len())
            .field("has_authorization", &self.authorization.is_some())
            .field("has_accept", &self.accept.is_some())
            .field("static_body_len", &self.static_body.len())
            .finish_non_exhaustive()
    }
}

impl Zeroize for WakeHookSecrets {
    fn zeroize(&mut self) {
        self.target_url.zeroize();
        if let Some(ref mut auth) = self.authorization {
            auth.zeroize();
        }
        self.authorization = None;
        if let Some(ref mut acc) = self.accept {
            acc.zeroize();
        }
        self.accept = None;
        self.static_body.zeroize();
    }
}

impl Drop for WakeHookSecrets {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WakeHookSecrets {}

/// Provenance of a local wake binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeBindingSource {
    PeerPublished,
    LocalManual,
}

/// Consent, host-pinning, and circuit-breaker lifecycle state for a wake binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeBindingState {
    PendingConsent,
    Trusted,
    ReconsentRequired,
    PausedCircuitBreaker,
    HalfOpenProbe,
    Cleared,
}

/// Persisted wake binding for a single `(group_id, bot_device_pubkey)`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeBindingRecord {
    pub bot_device_pubkey_hex: String,
    pub source: WakeBindingSource,
    pub state: WakeBindingState,
    #[serde(default)]
    pub last_seen_config_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_url_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_url_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_path_fp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_path_fp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_changed_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<WakeHookSecrets>,
    pub bot_min_interval_secs: u32,
    pub bot_max_per_day: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_min_interval_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_max_per_day: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(default)]
    pub updated_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_at_unix: Option<i64>,
    #[serde(default)]
    pub next_allowed_at_unix: i64,
    #[serde(default)]
    pub daily_utc_day: i64,
    #[serde(default)]
    pub daily_count: u32,
    #[serde(default)]
    pub pending_trailing_wake: bool,
    #[serde(default)]
    pub consecutive_4xx: u32,
    #[serde(default)]
    pub consecutive_transient: u32,
    #[serde(default)]
    pub half_open_in_flight: bool,
    #[serde(default)]
    pub half_open_consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wake_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wake_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_http_status: Option<u16>,
}

impl WakeBindingRecord {
    /// Effective cooldown interval (`max(local_min, bot_min)`, clamped to wire bounds).
    pub fn effective_min_interval_secs(&self) -> u32 {
        self.local_min_interval_secs
            .unwrap_or(self.bot_min_interval_secs)
            .max(self.bot_min_interval_secs)
            .clamp(WAKE_MIN_INTERVAL_MIN_SECS, WAKE_MIN_INTERVAL_MAX_SECS)
    }

    /// Effective daily wake budget (`min(local_max, bot_max)`, clamped to wire bounds).
    pub fn effective_max_per_day(&self) -> u32 {
        self.local_max_per_day
            .unwrap_or(self.bot_max_per_day)
            .min(self.bot_max_per_day)
            .clamp(WAKE_MAX_PER_DAY_MIN, WAKE_MAX_PER_DAY_MAX)
    }

    fn clear_secrets_and_mark_cleared(&mut self, now_unix: i64) {
        if let Some(ref mut s) = self.secrets {
            s.zeroize();
        }
        self.secrets = None;
        self.state = WakeBindingState::Cleared;
        self.pinned_url_host = None;
        self.current_url_host = None;
        self.trusted_path_fp = None;
        self.current_path_fp = None;
        self.path_changed_at_unix = None;
        self.local_min_interval_secs = None;
        self.local_max_per_day = None;
        self.expires_at_unix = None;
        self.pending_trailing_wake = false;
        self.consecutive_4xx = 0;
        self.consecutive_transient = 0;
        self.half_open_in_flight = false;
        self.half_open_consumed = false;
        self.updated_at_unix = now_unix;
    }
}

impl fmt::Debug for WakeBindingRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakeBindingRecord")
            .field("bot_device_pubkey_hex", &self.bot_device_pubkey_hex)
            .field("source", &self.source)
            .field("state", &self.state)
            .field("last_seen_config_seq", &self.last_seen_config_seq)
            .field("pinned_url_host", &self.pinned_url_host)
            .field("current_url_host", &self.current_url_host)
            .field("trusted_path_fp", &self.trusted_path_fp)
            .field("current_path_fp", &self.current_path_fp)
            .field("path_changed_at_unix", &self.path_changed_at_unix)
            .field("secrets", &self.secrets)
            .field("bot_min_interval_secs", &self.bot_min_interval_secs)
            .field("bot_max_per_day", &self.bot_max_per_day)
            .field("local_min_interval_secs", &self.local_min_interval_secs)
            .field("local_max_per_day", &self.local_max_per_day)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("updated_at_unix", &self.updated_at_unix)
            .field("trusted_at_unix", &self.trusted_at_unix)
            .field("next_allowed_at_unix", &self.next_allowed_at_unix)
            .field("daily_utc_day", &self.daily_utc_day)
            .field("daily_count", &self.daily_count)
            .field("pending_trailing_wake", &self.pending_trailing_wake)
            .field("consecutive_4xx", &self.consecutive_4xx)
            .field("consecutive_transient", &self.consecutive_transient)
            .field("half_open_in_flight", &self.half_open_in_flight)
            .field("half_open_consumed", &self.half_open_consumed)
            .field("last_wake_at_unix", &self.last_wake_at_unix)
            .field("last_wake_status", &self.last_wake_status)
            .field("last_http_status", &self.last_http_status)
            .finish()
    }
}

impl Zeroize for WakeBindingRecord {
    fn zeroize(&mut self) {
        if let Some(ref mut s) = self.secrets {
            s.zeroize();
        }
        self.secrets = None;
    }
}

impl Drop for WakeBindingRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WakeBindingRecord {}

/// Secret-free audit entry recorded on a publishing bot to warn if a previously authorized
/// waker device is later revoked (Design v2.1 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedWakerRecord {
    pub waker_device_pubkey_hex: String,
    pub config_seq: u64,
    pub url_host: String,
    pub published_at_unix: i64,
}

/// Root persisted schema of `<state_dir>/pens/<group_id_hex>/wakes.json`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PenWakesFile {
    pub version: u16,
    #[serde(default)]
    pub last_published_config_seq: u64,
    #[serde(default)]
    pub bindings: BTreeMap<String, WakeBindingRecord>,
    #[serde(default)]
    pub published_wakers: Vec<PublishedWakerRecord>,
}

impl Default for PenWakesFile {
    fn default() -> Self {
        Self {
            version: WAKES_FILE_VERSION,
            last_published_config_seq: 0,
            bindings: BTreeMap::new(),
            published_wakers: Vec::new(),
        }
    }
}

impl fmt::Debug for PenWakesFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenWakesFile")
            .field("version", &self.version)
            .field("last_published_config_seq", &self.last_published_config_seq)
            .field("bindings", &self.bindings)
            .field("published_wakers", &self.published_wakers)
            .finish()
    }
}

/// Secret-free read-only projection of a single [`WakeBindingRecord`].
///
/// Structurally excludes [`WakeHookSecrets`] (`target_url`, `authorization`, `accept`,
/// `static_body`) so `hogman wake list`, `status`, and `trust` cannot leak secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WakeBindingSummary {
    pub bot_device_pubkey_hex: String,
    pub source: WakeBindingSource,
    pub state: WakeBindingState,
    pub last_seen_config_seq: u64,
    pub pinned_url_host: Option<String>,
    pub current_url_host: Option<String>,
    pub trusted_path_fp: Option<String>,
    pub current_path_fp: Option<String>,
    pub path_changed_at_unix: Option<i64>,
    pub bot_min_interval_secs: u32,
    pub bot_max_per_day: u32,
    pub local_min_interval_secs: Option<u32>,
    pub local_max_per_day: Option<u32>,
    pub effective_min_interval_secs: u32,
    pub effective_max_per_day: u32,
    pub expires_at_unix: Option<i64>,
    pub updated_at_unix: i64,
    pub trusted_at_unix: Option<i64>,
    pub next_allowed_at_unix: i64,
    pub daily_utc_day: i64,
    pub daily_count: u32,
    pub pending_trailing_wake: bool,
    pub consecutive_4xx: u32,
    pub consecutive_transient: u32,
    pub half_open_in_flight: bool,
    pub half_open_consumed: bool,
    pub last_wake_at_unix: Option<i64>,
    pub last_wake_status: Option<String>,
    pub last_http_status: Option<u16>,
}

impl WakeBindingSummary {
    fn from_record(rec: &WakeBindingRecord) -> Self {
        Self {
            bot_device_pubkey_hex: rec.bot_device_pubkey_hex.clone(),
            source: rec.source,
            state: rec.state,
            last_seen_config_seq: rec.last_seen_config_seq,
            pinned_url_host: rec.pinned_url_host.clone(),
            current_url_host: rec.current_url_host.clone(),
            trusted_path_fp: rec.trusted_path_fp.clone(),
            current_path_fp: rec.current_path_fp.clone(),
            path_changed_at_unix: rec.path_changed_at_unix,
            bot_min_interval_secs: rec.bot_min_interval_secs,
            bot_max_per_day: rec.bot_max_per_day,
            local_min_interval_secs: rec.local_min_interval_secs,
            local_max_per_day: rec.local_max_per_day,
            effective_min_interval_secs: rec.effective_min_interval_secs(),
            effective_max_per_day: rec.effective_max_per_day(),
            expires_at_unix: rec.expires_at_unix,
            updated_at_unix: rec.updated_at_unix,
            trusted_at_unix: rec.trusted_at_unix,
            next_allowed_at_unix: rec.next_allowed_at_unix,
            daily_utc_day: rec.daily_utc_day,
            daily_count: rec.daily_count,
            pending_trailing_wake: rec.pending_trailing_wake,
            consecutive_4xx: rec.consecutive_4xx,
            consecutive_transient: rec.consecutive_transient,
            half_open_in_flight: rec.half_open_in_flight,
            half_open_consumed: rec.half_open_consumed,
            last_wake_at_unix: rec.last_wake_at_unix,
            last_wake_status: rec.last_wake_status.clone(),
            last_http_status: rec.last_http_status,
        }
    }

    /// Returns the effective daily wake count for the UTC day containing `now_unix` (`0` if rolled over).
    pub fn effective_daily_count(&self, now_unix: i64) -> u32 {
        let utc_day = now_unix.div_euclid(86_400);
        if self.daily_utc_day == utc_day {
            self.daily_count
        } else {
            0
        }
    }

    /// Returns `true` when this non-`Cleared` binding has reached or passed `expires_at_unix`
    /// (or lacks a bounded expiry, failing closed).
    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.state != WakeBindingState::Cleared
            && self.expires_at_unix.is_none_or(|exp| now_unix >= exp)
    }

    /// Returns `true` when a same-host rotation changed `current_path_fp` relative to `trusted_path_fp`.
    pub fn is_path_changed(&self) -> bool {
        self.path_changed_at_unix.is_some()
            && self.current_path_fp.is_some()
            && self.current_path_fp != self.trusted_path_fp
    }
}

/// Secret-free read-only projection of `<state_dir>/pens/<group_id_hex>/wakes.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PenWakesSummary {
    pub version: u16,
    pub last_published_config_seq: u64,
    pub bindings: BTreeMap<String, WakeBindingSummary>,
    pub published_wakers: Vec<PublishedWakerRecord>,
}

impl Zeroize for PenWakesFile {
    fn zeroize(&mut self) {
        for rec in self.bindings.values_mut() {
            rec.zeroize();
        }
        self.bindings.clear();
    }
}

impl Drop for PenWakesFile {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PenWakesFile {}

/// Input parameters for creating or updating a `LocalManual` wake binding (`hogman wake set`).
#[derive(Clone, PartialEq, Eq)]
pub struct LocalManualWakeInput {
    pub secrets: WakeHookSecrets,
    pub min_interval_secs: u32,
    pub max_per_day: u32,
    pub expires_at_unix: Option<i64>,
}

impl fmt::Debug for LocalManualWakeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalManualWakeInput")
            .field("secrets", &self.secrets)
            .field("min_interval_secs", &self.min_interval_secs)
            .field("max_per_day", &self.max_per_day)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl Zeroize for LocalManualWakeInput {
    fn zeroize(&mut self) {
        self.secrets.zeroize();
    }
}

impl Drop for LocalManualWakeInput {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for LocalManualWakeInput {}

/// Secret-free summary returned when `ingest_signed_wake_config_atomic` commits a new config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeIngestApplied {
    pub bot_device_pubkey_hex: String,
    pub config_seq: u64,
    pub previous_state: Option<WakeBindingState>,
    pub new_state: WakeBindingState,
    pub url_host: Option<String>,
    pub path_fp: Option<String>,
    pub path_changed: bool,
    pub is_clear: bool,
}

/// Result of atomic `SignedWakeConfig` ingestion under `.state.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeIngestResult {
    Applied(WakeIngestApplied),
    Duplicate,
    RejectedStaleSeq,
    RejectedLocalManualConflict,
    RejectedInvalid(String),
}

/// Reserved wake dispatch ticket returned by [`reserve_wake_slot_atomic`] after releasing
/// `.state.lock`, ready for outbound HTTPS POST execution.
#[derive(Clone, PartialEq, Eq)]
pub struct WakeReservation {
    pub pen_slug: String,
    pub bot_device_pubkey: Ed25519PublicKey,
    pub url_host: String,
    pub secrets: WakeHookSecrets,
    pub is_half_open_probe: bool,
    pub is_manual_test: bool,
}

impl fmt::Debug for WakeReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakeReservation")
            .field("pen_slug", &self.pen_slug)
            .field("bot_device_pubkey", &self.bot_device_pubkey)
            .field("url_host", &self.url_host)
            .field("secrets", &self.secrets)
            .field("is_half_open_probe", &self.is_half_open_probe)
            .field("is_manual_test", &self.is_manual_test)
            .finish()
    }
}

impl Zeroize for WakeReservation {
    fn zeroize(&mut self) {
        self.secrets.zeroize();
    }
}

impl Drop for WakeReservation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WakeReservation {}

/// Dispatch mode controlling cooldown coalescing, trailing wakes, transient retries,
/// and manual probe overrides in [`reserve_wake_slot_with_authority_atomic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeSlotMode {
    /// Standalone CLI inline best-effort wake: never mutates disk on cooldown, refuses
    /// `PausedCircuitBreaker`, zero retries.
    Standalone,
    /// Daemon immediate wake after accepted PO Box upload: atomically sets
    /// `pending_trailing_wake = true` on cooldown before returning `Cooldown`.
    Daemon,
    /// Daemon trailing coalesced wake after cooldown elapsed: requires
    /// `pending_trailing_wake == true` (else returns `NoTrailingPending`).
    DaemonTrailing,
    /// Daemon single transient retry: strictly requires `Trusted` ONLY (refuses
    /// `HalfOpenProbe` and `PausedCircuitBreaker`), bypasses cooldown once while
    /// enforcing daily cap, increments `daily_count`, and advances
    /// `next_allowed_at_unix = next_allowed_at_unix.max(now_unix + effective_min_interval)`.
    DaemonRetry,
    /// Explicit operator `hogman wake test` probe: permitted on `Trusted`, `HalfOpenProbe`,
    /// or `PausedCircuitBreaker`; never mutates disk on cooldown.
    ManualTest,
}

/// Fail-closed reason why [`reserve_wake_slot_atomic`] or
/// [`reserve_wake_slot_with_authority_atomic`] did not reserve an outbound wake slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeSlotRejection {
    PenNotActive,
    BotNotActive,
    NotFound,
    NotTrusted(WakeBindingState),
    Expired,
    HalfOpenBusy,
    HalfOpenConsumed,
    NoTrailingPending,
    DailyCapReached { daily_count: u32, max_per_day: u32 },
    Cooldown { retry_after_unix: i64 },
    MissingSecrets,
}

/// Outcome of [`reserve_wake_slot_atomic`] / [`reserve_wake_slot_with_authority_atomic`].
#[derive(Debug)]
pub enum WakeSlotReservation {
    Reserved(Box<WakeReservation>),
    Rejected(WakeSlotRejection),
}

/// Summary returned by [`record_wake_result_atomic`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeResultRecorded {
    pub previous_state: WakeBindingState,
    pub new_state: WakeBindingState,
    pub circuit_breaker_tripped: bool,
    /// Populated iff `circuit_breaker_tripped` is `true`:
    /// `"consecutive_4xx" | "consecutive_transient" | "half_open_probe_failed"`.
    pub trip_reason: Option<&'static str>,
    pub next_allowed_at_unix: i64,
}

/// Secret-free record of a previously authorized waker in `published_wakers` that is no longer
/// active in verified Layer-0 [`AuthorityState`] and therefore requires credential rotation
/// (Design v2.1 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedPublishedWaker {
    pub waker_device_pubkey_hex: String,
    pub url_host: String,
    pub config_seq: u64,
}

/// Result of reconciling `<state_dir>/pens/<gid>/wakes.json` against verified Layer-0
/// [`AuthorityState`] under `.state.lock`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakeAuthorityReconcileReport {
    pub purged_bot_bindings: usize,
    pub revoked_published_wakers: Vec<RevokedPublishedWaker>,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_pen_wakes_file(file: &PenWakesFile) -> Result<()> {
    if file.version != WAKES_FILE_VERSION {
        return Err(CliError::CorruptState(format!(
            "unsupported pen wakes store version {} (expected {WAKES_FILE_VERSION})",
            file.version
        )));
    }
    if file.bindings.len() > MAX_WAKE_BINDINGS_PER_PEN {
        return Err(CliError::CorruptState(format!(
            "pen wakes store exceeds maximum {MAX_WAKE_BINDINGS_PER_PEN} bindings"
        )));
    }
    if file.published_wakers.len() > MAX_PUBLISHED_WAKERS_PER_PEN {
        return Err(CliError::CorruptState(format!(
            "pen wakes store exceeds maximum {MAX_PUBLISHED_WAKERS_PER_PEN} published wakers"
        )));
    }
    for (key, rec) in &file.bindings {
        if !is_lower_hex_64(key) || rec.bot_device_pubkey_hex != *key {
            return Err(CliError::CorruptState(
                "pen wakes store contains invalid or mismatched bot_device_pubkey_hex".to_owned(),
            ));
        }
        Ed25519PublicKey::from_hex(key).map_err(|_| {
            CliError::CorruptState(
                "pen wakes store contains invalid Ed25519 bot_device_pubkey_hex".to_owned(),
            )
        })?;
        if rec.state == WakeBindingState::Cleared && rec.secrets.is_some() {
            return Err(CliError::CorruptState(
                "cleared wake binding unexpectedly retains secrets".to_owned(),
            ));
        }
    }
    for pw in &file.published_wakers {
        if !is_lower_hex_64(&pw.waker_device_pubkey_hex) {
            return Err(CliError::CorruptState(
                "pen wakes store contains invalid published_wakers waker_device_pubkey_hex"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

fn read_pen_wakes_locked(root_dir: &Path, group_id: &GroupId) -> Result<PenWakesFile> {
    let path = pen_wakes_file_path(root_dir, group_id);
    let Some(bytes) = read_private_file_bounded_readonly(&path, MAX_WAKES_FILE_BYTES)? else {
        return Ok(PenWakesFile::default());
    };
    let parsed: PenWakesFile = serde_json::from_slice(&bytes).map_err(|_| {
        CliError::CorruptState("corrupt pen wakes store (invalid JSON or schema)".to_owned())
    })?;
    validate_pen_wakes_file(&parsed)?;
    Ok(parsed)
}

fn write_pen_wakes_locked(
    root_dir: &Path,
    group_id: &GroupId,
    file: &PenWakesFile,
) -> Result<()> {
    validate_pen_wakes_file(file)?;
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(file).map_err(|_| {
        CliError::Config("failed serializing pen wakes store".to_owned())
    })?);
    if bytes.len() > MAX_WAKES_FILE_BYTES {
        return Err(CliError::Config(format!(
            "pen wakes store exceeds maximum {MAX_WAKES_FILE_BYTES}-byte limit"
        )));
    }
    atomic_write_private(&pen_wakes_file_path(root_dir, group_id), &bytes)
}

/// Loads `<root_dir>/pens/<gid>/wakes.json` under a shared `.state.lock` (strictly read-only).
pub fn load_pen_wakes_readonly(root_dir: &Path, group_id: &GroupId) -> Result<PenWakesFile> {
    let _lock = acquire_state_lock_shared(root_dir)?;
    read_pen_wakes_locked(root_dir, group_id)
}

/// Zero-wipes and deletes `<root_dir>/pens/<gid>/wakes.json`.
///
/// Caller MUST already hold an exclusive advisory lock on `<root_dir>/.state.lock`.
pub fn wipe_pen_wakes_file_locked(root_dir: &Path, group_id: &GroupId) -> Result<()> {
    wipe_and_remove_private_file(&pen_wakes_file_path(root_dir, group_id))
}

/// Atomically ingests a verified [`SignedWakeConfig`] under ONE exclusive `.state.lock`,
/// persisting `wakes.json` strictly BEFORE `replay.json`.
///
/// Enforces:
/// - Replay cache deduplication (`Duplicate` -> caller acks).
/// - Strict separation from `LocalManual` bindings (`RejectedLocalManualConflict`).
/// - Strictly monotonic `config_seq > last_seen_config_seq` (`RejectedStaleSeq`).
/// - Bounded default expiry (`expires_at_unix = None` -> `Some(now_unix + 365 days)`).
/// - Consent/pinning/half-open-probe state transitions per Design v2.1 §6 & §7.3.
pub fn ingest_signed_wake_config_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    sender_pk: [u8; 32],
    msg_id: [u8; POBOX_ID_LEN],
    sent_at_unix: i64,
    now_unix: i64,
    cfg: &SignedWakeConfig,
) -> Result<WakeIngestResult> {
    if cfg.group_id != *group_id || cfg.bot_device_pubkey.as_bytes() != &sender_pk {
        return Ok(WakeIngestResult::RejectedInvalid(
            "SignedWakeConfig group_id or bot_device_pubkey mismatch".to_owned(),
        ));
    }
    if let Err(err) = cfg.validate() {
        return Ok(WakeIngestResult::RejectedInvalid(err.to_string()));
    }
    if let Err(err) = cfg.validate_expiry_for_receipt(now_unix) {
        return Ok(WakeIngestResult::RejectedInvalid(err.to_string()));
    }

    let parsed_upsert = match &cfg.action {
        WakeAction::Upsert(u) => match validate_webhook_url(&u.target_url) {
            Ok(parsed) => Some(parsed),
            Err(err) => return Ok(WakeIngestResult::RejectedInvalid(err.to_string())),
        },
        WakeAction::Clear => None,
    };

    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let rp_path = replay_path(root_dir, group_id);
    let mut replay = PoboxReplayCache::load_from_path(&rp_path)?;

    if !replay.check_and_record(sender_pk, msg_id, sent_at_unix, now_unix)? {
        return Ok(WakeIngestResult::Duplicate);
    }

    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let bot_hex = cfg.bot_device_pubkey.to_hex();

    if let Some(existing) = file.bindings.get(&bot_hex) {
        if existing.source == WakeBindingSource::LocalManual {
            return Ok(WakeIngestResult::RejectedLocalManualConflict);
        }
        if cfg.config_seq <= existing.last_seen_config_seq {
            return Ok(WakeIngestResult::RejectedStaleSeq);
        }
    } else if file.bindings.len() >= MAX_WAKE_BINDINGS_PER_PEN {
        return Ok(WakeIngestResult::RejectedInvalid(format!(
            "pen wake bindings limit ({MAX_WAKE_BINDINGS_PER_PEN}) reached"
        )));
    }

    let applied = match &cfg.action {
        WakeAction::Clear => {
            let prev_state = file.bindings.get(&bot_hex).map(|r| r.state);
            if let Some(rec) = file.bindings.get_mut(&bot_hex) {
                rec.clear_secrets_and_mark_cleared(now_unix);
                rec.last_seen_config_seq = cfg.config_seq;
            } else {
                file.bindings.insert(
                    bot_hex.clone(),
                    WakeBindingRecord {
                        bot_device_pubkey_hex: bot_hex.clone(),
                        source: WakeBindingSource::PeerPublished,
                        state: WakeBindingState::Cleared,
                        last_seen_config_seq: cfg.config_seq,
                        pinned_url_host: None,
                        current_url_host: None,
                        trusted_path_fp: None,
                        current_path_fp: None,
                        path_changed_at_unix: None,
                        secrets: None,
                        bot_min_interval_secs: WAKE_MIN_INTERVAL_MIN_SECS,
                        bot_max_per_day: WAKE_MAX_PER_DAY_MIN,
                        local_min_interval_secs: None,
                        local_max_per_day: None,
                        expires_at_unix: None,
                        updated_at_unix: now_unix,
                        trusted_at_unix: None,
                        next_allowed_at_unix: 0,
                        daily_utc_day: 0,
                        daily_count: 0,
                        pending_trailing_wake: false,
                        consecutive_4xx: 0,
                        consecutive_transient: 0,
                        half_open_in_flight: false,
                        half_open_consumed: false,
                        last_wake_at_unix: None,
                        last_wake_status: None,
                        last_http_status: None,
                    },
                );
            }
            WakeIngestApplied {
                bot_device_pubkey_hex: bot_hex,
                config_seq: cfg.config_seq,
                previous_state: prev_state,
                new_state: WakeBindingState::Cleared,
                url_host: None,
                path_fp: None,
                path_changed: false,
                is_clear: true,
            }
        }
        WakeAction::Upsert(u) => {
            let parsed = parsed_upsert.expect("validated above for Upsert");
            let path_fp = compute_wake_path_fp(
                group_id,
                &cfg.bot_device_pubkey,
                &parsed.normalized_path_and_query,
            );
            let effective_expires_at = Some(
                u.expires_at_unix
                    .unwrap_or_else(|| now_unix.saturating_add(MAX_WAKE_CONFIG_TTL_SECS)),
            );
            let new_secrets = WakeHookSecrets {
                target_url: u.target_url.clone(),
                authorization: u.authorization.clone(),
                accept: u.accept.clone(),
                static_body: u.static_body.clone(),
            };

            let prev_state = file.bindings.get(&bot_hex).map(|r| r.state);
            let same_pinned_host = file
                .bindings
                .get(&bot_hex)
                .and_then(|r| r.pinned_url_host.as_deref())
                == Some(parsed.url_host.as_str());

            let (new_state, path_changed) = if let Some(rec) = file.bindings.get_mut(&bot_hex) {
                if let Some(ref mut old_secrets) = rec.secrets {
                    old_secrets.zeroize();
                }
                rec.secrets = Some(new_secrets);
                rec.source = WakeBindingSource::PeerPublished;
                rec.last_seen_config_seq = cfg.config_seq;
                rec.current_url_host = Some(parsed.url_host.clone());
                rec.current_path_fp = Some(path_fp.clone());
                rec.bot_min_interval_secs = u.min_interval_secs;
                rec.bot_max_per_day = u.max_per_day;
                rec.expires_at_unix = effective_expires_at;
                rec.updated_at_unix = now_unix;

                match rec.state {
                    WakeBindingState::PendingConsent | WakeBindingState::Cleared => {
                        rec.state = WakeBindingState::PendingConsent;
                        rec.pinned_url_host = None;
                        rec.trusted_path_fp = None;
                        rec.path_changed_at_unix = None;
                        rec.local_min_interval_secs = None;
                        rec.local_max_per_day = None;
                        rec.pending_trailing_wake = false;
                        rec.consecutive_4xx = 0;
                        rec.consecutive_transient = 0;
                        rec.half_open_in_flight = false;
                        rec.half_open_consumed = false;
                        (WakeBindingState::PendingConsent, false)
                    }
                    WakeBindingState::Trusted | WakeBindingState::HalfOpenProbe
                        if same_pinned_host =>
                    {
                        rec.half_open_in_flight = false;
                        rec.half_open_consumed = false;
                        let changed = rec.trusted_path_fp.as_deref() != Some(path_fp.as_str());
                        rec.path_changed_at_unix = if changed { Some(now_unix) } else { None };
                        (rec.state, changed)
                    }
                    WakeBindingState::PausedCircuitBreaker if same_pinned_host => {
                        rec.state = WakeBindingState::HalfOpenProbe;
                        rec.half_open_in_flight = false;
                        rec.half_open_consumed = false;
                        rec.pending_trailing_wake = false;
                        let changed = rec.trusted_path_fp.as_deref() != Some(path_fp.as_str());
                        rec.path_changed_at_unix = if changed { Some(now_unix) } else { None };
                        (WakeBindingState::HalfOpenProbe, changed)
                    }
                    WakeBindingState::Trusted
                    | WakeBindingState::HalfOpenProbe
                    | WakeBindingState::PausedCircuitBreaker
                    | WakeBindingState::ReconsentRequired => {
                        rec.state = WakeBindingState::ReconsentRequired;
                        rec.pending_trailing_wake = false;
                        rec.half_open_in_flight = false;
                        rec.half_open_consumed = false;
                        rec.path_changed_at_unix = None;
                        (WakeBindingState::ReconsentRequired, false)
                    }
                }
            } else {
                file.bindings.insert(
                    bot_hex.clone(),
                    WakeBindingRecord {
                        bot_device_pubkey_hex: bot_hex.clone(),
                        source: WakeBindingSource::PeerPublished,
                        state: WakeBindingState::PendingConsent,
                        last_seen_config_seq: cfg.config_seq,
                        pinned_url_host: None,
                        current_url_host: Some(parsed.url_host.clone()),
                        trusted_path_fp: None,
                        current_path_fp: Some(path_fp.clone()),
                        path_changed_at_unix: None,
                        secrets: Some(new_secrets),
                        bot_min_interval_secs: u.min_interval_secs,
                        bot_max_per_day: u.max_per_day,
                        local_min_interval_secs: None,
                        local_max_per_day: None,
                        expires_at_unix: effective_expires_at,
                        updated_at_unix: now_unix,
                        trusted_at_unix: None,
                        next_allowed_at_unix: 0,
                        daily_utc_day: 0,
                        daily_count: 0,
                        pending_trailing_wake: false,
                        consecutive_4xx: 0,
                        consecutive_transient: 0,
                        half_open_in_flight: false,
                        half_open_consumed: false,
                        last_wake_at_unix: None,
                        last_wake_status: None,
                        last_http_status: None,
                    },
                );
                (WakeBindingState::PendingConsent, false)
            };

            WakeIngestApplied {
                bot_device_pubkey_hex: bot_hex,
                config_seq: cfg.config_seq,
                previous_state: prev_state,
                new_state,
                url_host: Some(parsed.url_host.clone()),
                path_fp: Some(path_fp),
                path_changed,
                is_clear: false,
            }
        }
    };

    // Persist wakes.json STRICTLY BEFORE replay.json under the same exclusive `.state.lock`.
    write_pen_wakes_locked(root_dir, group_id, &file)?;
    replay.save_to_path(&rp_path)?;

    Ok(WakeIngestResult::Applied(applied))
}

/// Explicitly trusts a stored wake binding, pinning `pinned_url_host` to `expected_host`,
/// latching `trusted_path_fp`, clearing any circuit breaker or half-open flags, and recording
/// local rate caps that future same-host rotations cannot relax.
pub fn trust_wake_binding_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    bot_device_pubkey: &Ed25519PublicKey,
    expected_host: &str,
    local_min_interval_secs: Option<u32>,
    local_max_per_day: Option<u32>,
    now_unix: i64,
) -> Result<WakeBindingRecord> {
    if let Some(min_iv) = local_min_interval_secs
        && !(WAKE_MIN_INTERVAL_MIN_SECS..=WAKE_MIN_INTERVAL_MAX_SECS).contains(&min_iv)
    {
        return Err(CliError::Config(format!(
            "local min_interval_secs {min_iv} must be in {WAKE_MIN_INTERVAL_MIN_SECS}..={WAKE_MIN_INTERVAL_MAX_SECS}"
        )));
    }
    if let Some(max_day) = local_max_per_day
        && !(WAKE_MAX_PER_DAY_MIN..=WAKE_MAX_PER_DAY_MAX).contains(&max_day)
    {
        return Err(CliError::Config(format!(
            "local max_per_day {max_day} must be in {WAKE_MAX_PER_DAY_MIN}..={WAKE_MAX_PER_DAY_MAX}"
        )));
    }

    let expected_host_norm = expected_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if expected_host_norm.is_empty() {
        return Err(CliError::Config(
            "expected wake host must not be empty".to_owned(),
        ));
    }

    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let bot_hex = bot_device_pubkey.to_hex();
    let Some(rec) = file.bindings.get_mut(&bot_hex) else {
        return Err(CliError::Config(
            "no wake binding found for target bot device".to_owned(),
        ));
    };
    if rec.state == WakeBindingState::Cleared {
        return Err(CliError::Config(
            "cannot trust a cleared wake binding".to_owned(),
        ));
    }
    let Some(ref secrets) = rec.secrets else {
        return Err(CliError::Config(
            "wake binding has no webhook configuration to trust".to_owned(),
        ));
    };
    if rec.expires_at_unix.is_none_or(|exp| now_unix >= exp) {
        return Err(CliError::Config(
            "cannot trust an expired wake binding".to_owned(),
        ));
    }

    let parsed = validate_webhook_url(&secrets.target_url)
        .map_err(|err| CliError::Config(err.to_string()))?;
    if parsed.url_host != expected_host_norm {
        return Err(CliError::Config(
            "expected wake host does not match the stored binding host".to_owned(),
        ));
    }

    let path_fp = compute_wake_path_fp(
        group_id,
        bot_device_pubkey,
        &parsed.normalized_path_and_query,
    );

    rec.state = WakeBindingState::Trusted;
    rec.pinned_url_host = Some(parsed.url_host.clone());
    rec.current_url_host = Some(parsed.url_host.clone());
    rec.trusted_path_fp = Some(path_fp.clone());
    rec.current_path_fp = Some(path_fp);
    rec.path_changed_at_unix = None;
    rec.local_min_interval_secs = Some(local_min_interval_secs.unwrap_or(rec.bot_min_interval_secs));
    rec.local_max_per_day = Some(local_max_per_day.unwrap_or(rec.bot_max_per_day));
    rec.consecutive_4xx = 0;
    rec.consecutive_transient = 0;
    rec.half_open_in_flight = false;
    rec.half_open_consumed = false;
    rec.trusted_at_unix = Some(now_unix);
    rec.updated_at_unix = now_unix;

    let out = rec.clone();
    write_pen_wakes_locked(root_dir, group_id, &file)?;
    Ok(out)
}

/// Creates or updates a `LocalManual` wake binding (`hogman wake set`).
///
/// Refuses silently overwriting an active `PeerPublished` binding without prior removal,
/// enforces `30..=86_400`s cooldown and `1..=500`/day bounds, and defaults omitted
/// `expires_at_unix` to `now_unix + 365 days`.
pub fn set_local_manual_wake_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    bot_device_pubkey: &Ed25519PublicKey,
    input: LocalManualWakeInput,
    now_unix: i64,
) -> Result<WakeBindingRecord> {
    let parsed = validate_webhook_url(&input.secrets.target_url)
        .map_err(|err| CliError::Config(err.to_string()))?;
    if let Some(ref auth) = input.secrets.authorization {
        validate_wake_authorization(auth).map_err(|err| CliError::Config(err.to_string()))?;
    }
    if let Some(ref acc) = input.secrets.accept {
        validate_wake_accept(acc).map_err(|err| CliError::Config(err.to_string()))?;
    }
    validate_wake_static_body(&input.secrets.static_body)
        .map_err(|err| CliError::Config(err.to_string()))?;
    if !(WAKE_MIN_INTERVAL_MIN_SECS..=WAKE_MIN_INTERVAL_MAX_SECS).contains(&input.min_interval_secs)
    {
        return Err(CliError::Config(format!(
            "min_interval_secs {} must be in {WAKE_MIN_INTERVAL_MIN_SECS}..={WAKE_MIN_INTERVAL_MAX_SECS}",
            input.min_interval_secs
        )));
    }
    if !(WAKE_MAX_PER_DAY_MIN..=WAKE_MAX_PER_DAY_MAX).contains(&input.max_per_day) {
        return Err(CliError::Config(format!(
            "max_per_day {} must be in {WAKE_MAX_PER_DAY_MIN}..={WAKE_MAX_PER_DAY_MAX}",
            input.max_per_day
        )));
    }

    let effective_expires_at = match input.expires_at_unix {
        Some(exp) => {
            if exp <= now_unix {
                return Err(CliError::Config(
                    "expires_at_unix must be in the future".to_owned(),
                ));
            }
            let max_exp = now_unix.saturating_add(MAX_WAKE_CONFIG_TTL_SECS);
            if exp > max_exp {
                return Err(CliError::Config(format!(
                    "expires_at_unix exceeds maximum TTL of {MAX_WAKE_CONFIG_TTL_SECS}s"
                )));
            }
            Some(exp)
        }
        None => Some(now_unix.saturating_add(MAX_WAKE_CONFIG_TTL_SECS)),
    };

    let path_fp = compute_wake_path_fp(
        group_id,
        bot_device_pubkey,
        &parsed.normalized_path_and_query,
    );

    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let bot_hex = bot_device_pubkey.to_hex();

    let (preserved_seq, next_allowed_at_unix, daily_utc_day, daily_count) =
        if let Some(existing) = file.bindings.get(&bot_hex) {
            if existing.source == WakeBindingSource::PeerPublished
                && existing.state != WakeBindingState::Cleared
            {
                return Err(CliError::Config(
                    "cannot overwrite peer-published wake binding; remove it first".to_owned(),
                ));
            }
            (
                existing.last_seen_config_seq,
                existing.next_allowed_at_unix,
                existing.daily_utc_day,
                existing.daily_count,
            )
        } else {
            if file.bindings.len() >= MAX_WAKE_BINDINGS_PER_PEN {
                return Err(CliError::Config(format!(
                    "pen wake bindings limit ({MAX_WAKE_BINDINGS_PER_PEN}) reached"
                )));
            }
            (0, 0, 0, 0)
        };

    let record = WakeBindingRecord {
        bot_device_pubkey_hex: bot_hex.clone(),
        source: WakeBindingSource::LocalManual,
        state: WakeBindingState::Trusted,
        last_seen_config_seq: preserved_seq,
        pinned_url_host: Some(parsed.url_host.clone()),
        current_url_host: Some(parsed.url_host.clone()),
        trusted_path_fp: Some(path_fp.clone()),
        current_path_fp: Some(path_fp),
        path_changed_at_unix: None,
        secrets: Some(input.secrets.clone()),
        bot_min_interval_secs: input.min_interval_secs,
        bot_max_per_day: input.max_per_day,
        local_min_interval_secs: Some(input.min_interval_secs),
        local_max_per_day: Some(input.max_per_day),
        expires_at_unix: effective_expires_at,
        updated_at_unix: now_unix,
        trusted_at_unix: Some(now_unix),
        next_allowed_at_unix,
        daily_utc_day,
        daily_count,
        pending_trailing_wake: false,
        consecutive_4xx: 0,
        consecutive_transient: 0,
        half_open_in_flight: false,
        half_open_consumed: false,
        last_wake_at_unix: None,
        last_wake_status: None,
        last_http_status: None,
    };

    if let Some(mut prev) = file.bindings.insert(bot_hex, record.clone()) {
        prev.zeroize();
    }
    write_pen_wakes_locked(root_dir, group_id, &file)?;
    Ok(record)
}

/// Removes a local wake binding.
///
/// - For `PeerPublished` bindings (or any binding carrying a non-zero `last_seen_config_seq`
///   anti-replay floor): zero-wipes all secret/host/path/expiry fields and keeps a secret-free
///   `Cleared` tombstone with `last_seen_config_seq` intact.
/// - For `LocalManual` bindings with `last_seen_config_seq == 0`: deletes the entry outright
///   (and wipes `wakes.json` if no bindings or `published_wakers` remain).
pub fn remove_wake_binding_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    bot_device_pubkey: &Ed25519PublicKey,
    now_unix: i64,
) -> Result<bool> {
    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let bot_hex = bot_device_pubkey.to_hex();

    let Some(existing) = file.bindings.get(&bot_hex) else {
        return Ok(false);
    };

    if existing.source == WakeBindingSource::LocalManual && existing.last_seen_config_seq == 0 {
        if let Some(mut removed) = file.bindings.remove(&bot_hex) {
            removed.zeroize();
        }
        if file.bindings.is_empty()
            && file.published_wakers.is_empty()
            && file.last_published_config_seq == 0
        {
            wipe_pen_wakes_file_locked(root_dir, group_id)?;
        } else {
            write_pen_wakes_locked(root_dir, group_id, &file)?;
        }
        return Ok(true);
    }

    let rec = file.bindings.get_mut(&bot_hex).expect("checked above");
    let was_active = rec.state != WakeBindingState::Cleared || rec.secrets.is_some();
    rec.source = WakeBindingSource::PeerPublished;
    rec.clear_secrets_and_mark_cleared(now_unix);
    write_pen_wakes_locked(root_dir, group_id, &file)?;
    Ok(was_active)
}

/// Atomically verifies pen `Active` status, binding trust/expiry/half-open/cooldown/daily-cap
/// invariants under `.state.lock`, reserves one outbound wake slot, writes `wakes.json`, and
/// releases `.state.lock` strictly BEFORE any outbound network I/O.
///
/// Production dispatchers MUST call [`reserve_wake_slot_with_authority_atomic`] so Layer-0
/// `AuthorityState` membership and revocation status are verified fail-closed before reading
/// any secrets.
pub fn reserve_wake_slot_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    bot_device_pubkey: &Ed25519PublicKey,
    now_unix: i64,
    is_manual_test: bool,
) -> Result<WakeSlotReservation> {
    let mode = if is_manual_test {
        WakeSlotMode::ManualTest
    } else {
        WakeSlotMode::Standalone
    };
    reserve_wake_slot_inner(root_dir, group_id, None, bot_device_pubkey, now_unix, mode)
}

/// Atomically verifies Layer-0 [`AuthorityState`] (pen active & not frozen/pending-delete,
/// `bot_device_pubkey` active & not revoked) BEFORE acquiring `.state.lock` or reading secrets,
/// then validates persisted pen `Active` status, binding state, expiry, URL/pinned-host match,
/// half-open/trailing/retry/daily-cap/cooldown invariants under `.state.lock`, reserves one
/// outbound wake slot, persists `wakes.json`, and releases `.state.lock` before any network I/O.
pub fn reserve_wake_slot_with_authority_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    authority: &AuthorityState,
    bot_device_pubkey: &Ed25519PublicKey,
    now_unix: i64,
    mode: WakeSlotMode,
) -> Result<WakeSlotReservation> {
    reserve_wake_slot_inner(
        root_dir,
        group_id,
        Some(authority),
        bot_device_pubkey,
        now_unix,
        mode,
    )
}

fn reserve_wake_slot_inner(
    root_dir: &Path,
    group_id: &GroupId,
    authority: Option<&AuthorityState>,
    bot_device_pubkey: &Ed25519PublicKey,
    now_unix: i64,
    mode: WakeSlotMode,
) -> Result<WakeSlotReservation> {
    // Fail closed BEFORE locking or reading any secrets if Layer-0 AuthorityState says the pen
    // or target bot device is not active.
    if let Some(auth) = authority {
        if auth.group_id() != *group_id || auth.is_frozen() || auth.is_pending_delete() {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::PenNotActive,
            ));
        }
        if !auth.active_devices().contains_key(bot_device_pubkey)
            || auth.revoked_pubkeys().contains(bot_device_pubkey)
        {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::BotNotActive,
            ));
        }
    }

    let _lock = acquire_state_lock_exclusive(root_dir)?;

    let pens = read_persisted_pens(root_dir)?;
    let Some(pen_rec) = pens.get(group_id) else {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::PenNotActive,
        ));
    };
    if !matches!(pen_rec.status, PenLifecycleStatus::Active) {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::PenNotActive,
        ));
    }
    let pen_slug = pen_rec.pen_slug.clone();

    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let bot_hex = bot_device_pubkey.to_hex();
    let Some(rec) = file.bindings.get_mut(&bot_hex) else {
        return Ok(WakeSlotReservation::Rejected(WakeSlotRejection::NotFound));
    };

    let is_manual_test = mode == WakeSlotMode::ManualTest;
    let state_allowed = match mode {
        WakeSlotMode::DaemonRetry => rec.state == WakeBindingState::Trusted,
        WakeSlotMode::ManualTest => matches!(
            rec.state,
            WakeBindingState::Trusted
                | WakeBindingState::HalfOpenProbe
                | WakeBindingState::PausedCircuitBreaker
        ),
        WakeSlotMode::Standalone | WakeSlotMode::Daemon | WakeSlotMode::DaemonTrailing => {
            matches!(
                rec.state,
                WakeBindingState::Trusted | WakeBindingState::HalfOpenProbe
            )
        }
    };
    if !state_allowed {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::NotTrusted(rec.state),
        ));
    }

    let Some(ref secrets) = rec.secrets else {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::MissingSecrets,
        ));
    };

    if rec.expires_at_unix.is_none_or(|exp| now_unix >= exp) {
        return Ok(WakeSlotReservation::Rejected(WakeSlotRejection::Expired));
    }

    let is_half_open_probe = rec.state == WakeBindingState::HalfOpenProbe;
    if is_half_open_probe {
        if rec.half_open_in_flight {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::HalfOpenBusy,
            ));
        }
        if !is_manual_test && rec.half_open_consumed {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::HalfOpenConsumed,
            ));
        }
    }

    // Defense-in-depth against on-disk tampering: confirm URL still validates and matches
    // `pinned_url_host` strictly BEFORE checking cooldown or setting `pending_trailing_wake`.
    let parsed = validate_webhook_url(&secrets.target_url)
        .map_err(|err| CliError::CorruptState(err.to_string()))?;
    if rec.pinned_url_host.as_deref() != Some(parsed.url_host.as_str()) {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::NotTrusted(WakeBindingState::ReconsentRequired),
        ));
    }

    if mode == WakeSlotMode::DaemonTrailing && !rec.pending_trailing_wake {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::NoTrailingPending,
        ));
    }

    let utc_day = now_unix.div_euclid(86_400);
    let (current_daily_count, day_rolled_over) = if rec.daily_utc_day != utc_day {
        (0, true)
    } else {
        (rec.daily_count, false)
    };
    let effective_max_per_day = rec.effective_max_per_day();
    if current_daily_count >= effective_max_per_day {
        return Ok(WakeSlotReservation::Rejected(
            WakeSlotRejection::DailyCapReached {
                daily_count: current_daily_count,
                max_per_day: effective_max_per_day,
            },
        ));
    }

    if mode != WakeSlotMode::DaemonRetry && now_unix < rec.next_allowed_at_unix {
        let retry_after_unix = rec.next_allowed_at_unix;
        if mode == WakeSlotMode::Daemon && !rec.pending_trailing_wake {
            rec.pending_trailing_wake = true;
            rec.updated_at_unix = now_unix;
            write_pen_wakes_locked(root_dir, group_id, &file)?;
        }
        return Ok(WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown {
            retry_after_unix,
        }));
    }

    if day_rolled_over {
        rec.daily_utc_day = utc_day;
        rec.daily_count = 0;
    }

    let effective_min_interval = rec.effective_min_interval_secs();
    let candidate_next = now_unix.saturating_add(i64::from(effective_min_interval));
    if mode == WakeSlotMode::DaemonRetry {
        rec.next_allowed_at_unix = rec.next_allowed_at_unix.max(candidate_next);
    } else {
        rec.next_allowed_at_unix = candidate_next;
    }
    rec.daily_count = rec.daily_count.saturating_add(1);
    rec.pending_trailing_wake = false;
    if is_half_open_probe {
        rec.half_open_in_flight = true;
    }
    rec.updated_at_unix = now_unix;

    let reserved_secrets = secrets.clone();
    let url_host = parsed.url_host.clone();

    write_pen_wakes_locked(root_dir, group_id, &file)?;

    Ok(WakeSlotReservation::Reserved(Box::new(WakeReservation {
        pen_slug,
        bot_device_pubkey: *bot_device_pubkey,
        url_host,
        secrets: reserved_secrets,
        is_half_open_probe,
        is_manual_test,
    })))
}

/// Atomically records the [`WakeHttpOutcome`] of an outbound wake POST, driving circuit-breaker
/// thresholds (`>= 3` non-429 `4xx`, `>= 10` `5xx`/transport errors), `429 Retry-After` backoff,
/// and single-shot `HalfOpenProbe` resolution (Design v2.1 §7.3).
pub fn record_wake_result_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    bot_device_pubkey: &Ed25519PublicKey,
    outcome: &WakeHttpOutcome,
    now_unix: i64,
) -> Result<Option<WakeResultRecorded>> {
    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let bot_hex = bot_device_pubkey.to_hex();
    let Some(rec) = file.bindings.get_mut(&bot_hex) else {
        return Ok(None);
    };

    // Never resurrect a binding that was cleared or transitioned to consent-required
    // while the outbound POST was in flight.
    if matches!(
        rec.state,
        WakeBindingState::PendingConsent
            | WakeBindingState::ReconsentRequired
            | WakeBindingState::Cleared
    ) {
        rec.half_open_in_flight = false;
        let state = rec.state;
        let next_allowed = rec.next_allowed_at_unix;
        write_pen_wakes_locked(root_dir, group_id, &file)?;
        return Ok(Some(WakeResultRecorded {
            previous_state: state,
            new_state: state,
            circuit_breaker_tripped: false,
            trip_reason: None,
            next_allowed_at_unix: next_allowed,
        }));
    }

    let previous_state = rec.state;
    rec.last_wake_at_unix = Some(now_unix);
    rec.updated_at_unix = now_unix;
    let mut candidate_trip_reason: Option<&'static str> = None;

    match *outcome {
        WakeHttpOutcome::HttpStatus { status, .. } if (200..=299).contains(&status) => {
            rec.state = WakeBindingState::Trusted;
            rec.consecutive_4xx = 0;
            rec.consecutive_transient = 0;
            rec.half_open_in_flight = false;
            rec.half_open_consumed = false;
            rec.last_wake_status = Some("ok".to_owned());
            rec.last_http_status = Some(status);
        }
        WakeHttpOutcome::HttpStatus {
            status: 429,
            retry_after_secs,
            ..
        } => {
            let backoff = retry_after_secs
                .unwrap_or(WAKE_RETRY_AFTER_DEFAULT_SECS)
                .clamp(WAKE_RETRY_AFTER_MIN_SECS, WAKE_RETRY_AFTER_MAX_SECS)
                as i64;
            rec.next_allowed_at_unix = rec
                .next_allowed_at_unix
                .max(now_unix.saturating_add(backoff));
            rec.last_wake_status = Some("http_429".to_owned());
            rec.last_http_status = Some(429);
            if previous_state == WakeBindingState::HalfOpenProbe {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.half_open_in_flight = false;
                rec.half_open_consumed = true;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("half_open_probe_failed");
            }
        }
        WakeHttpOutcome::HttpStatus { status, .. } if (400..=499).contains(&status) => {
            rec.last_wake_status = Some(format!("http_{status}"));
            rec.last_http_status = Some(status);
            rec.consecutive_4xx = rec.consecutive_4xx.saturating_add(1);
            if previous_state == WakeBindingState::HalfOpenProbe {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.half_open_in_flight = false;
                rec.half_open_consumed = true;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("half_open_probe_failed");
            } else if rec.consecutive_4xx >= WAKE_CIRCUIT_BREAKER_4XX_THRESHOLD {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("consecutive_4xx");
            }
        }
        WakeHttpOutcome::HttpStatus { status, .. } => {
            rec.last_wake_status = Some(format!("http_{status}"));
            rec.last_http_status = Some(status);
            rec.consecutive_transient = rec.consecutive_transient.saturating_add(1);
            if previous_state == WakeBindingState::HalfOpenProbe {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.half_open_in_flight = false;
                rec.half_open_consumed = true;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("half_open_probe_failed");
            } else if rec.consecutive_transient >= WAKE_CIRCUIT_BREAKER_TRANSIENT_THRESHOLD {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("consecutive_transient");
            }
        }
        WakeHttpOutcome::Error { class, .. } => {
            rec.last_wake_status = Some(class.as_str().to_owned());
            rec.last_http_status = None;
            rec.consecutive_transient = rec.consecutive_transient.saturating_add(1);
            if previous_state == WakeBindingState::HalfOpenProbe {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.half_open_in_flight = false;
                rec.half_open_consumed = true;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("half_open_probe_failed");
            } else if rec.consecutive_transient >= WAKE_CIRCUIT_BREAKER_TRANSIENT_THRESHOLD {
                rec.state = WakeBindingState::PausedCircuitBreaker;
                rec.pending_trailing_wake = false;
                candidate_trip_reason = Some("consecutive_transient");
            }
        }
    }

    let new_state = rec.state;
    let next_allowed_at_unix = rec.next_allowed_at_unix;
    let circuit_breaker_tripped = previous_state != WakeBindingState::PausedCircuitBreaker
        && new_state == WakeBindingState::PausedCircuitBreaker;
    let trip_reason = if circuit_breaker_tripped {
        candidate_trip_reason
    } else {
        None
    };

    write_pen_wakes_locked(root_dir, group_id, &file)?;

    Ok(Some(WakeResultRecorded {
        previous_state,
        new_state,
        circuit_breaker_tripped,
        trip_reason,
        next_allowed_at_unix,
    }))
}

fn collect_revoked_published_wakers(
    file: &PenWakesFile,
    state: &AuthorityState,
) -> Vec<RevokedPublishedWaker> {
    let mut dedup: BTreeMap<(String, String), u64> = BTreeMap::new();
    for pw in &file.published_wakers {
        let active = Ed25519PublicKey::from_hex(&pw.waker_device_pubkey_hex).is_ok_and(|pk| {
            state.active_devices().contains_key(&pk) && !state.revoked_pubkeys().contains(&pk)
        });
        if !active {
            let key = (pw.waker_device_pubkey_hex.clone(), pw.url_host.clone());
            dedup
                .entry(key)
                .and_modify(|seq| *seq = (*seq).max(pw.config_seq))
                .or_insert(pw.config_seq);
        }
    }
    dedup
        .into_iter()
        .map(
            |((waker_device_pubkey_hex, url_host), config_seq)| RevokedPublishedWaker {
                waker_device_pubkey_hex,
                url_host,
                config_seq,
            },
        )
        .collect()
}

/// Reconciles `<root_dir>/pens/<gid>/wakes.json` against verified Layer-0 [`AuthorityState`]
/// in a single locked read:
/// 1. Wipes secrets and transitions to `Cleared` (preserving `last_seen_config_seq`) for every
///    stored bot binding whose `bot_device_pubkey` is inactive or revoked.
/// 2. Collects deduplicated revoked `published_wakers` entries requiring credential rotation
///    (Design v2.1 §4.2).
///
/// Caller MUST already hold an exclusive advisory lock on `<root_dir>/.state.lock`.
pub fn reconcile_wakes_with_authority_locked(
    root_dir: &Path,
    group_id: &GroupId,
    state: &AuthorityState,
) -> Result<WakeAuthorityReconcileReport> {
    let path = pen_wakes_file_path(root_dir, group_id);
    let Some(bytes) = read_private_file_bounded_readonly(&path, MAX_WAKES_FILE_BYTES)? else {
        return Ok(WakeAuthorityReconcileReport::default());
    };
    let mut file: PenWakesFile = serde_json::from_slice(&bytes).map_err(|_| {
        CliError::CorruptState("corrupt pen wakes store (invalid JSON or schema)".to_owned())
    })?;
    validate_pen_wakes_file(&file)?;

    let now_unix = crate::unix_now_secs();
    let mut purged_bot_bindings = 0usize;
    for (bot_hex, rec) in &mut file.bindings {
        let active = Ed25519PublicKey::from_hex(bot_hex).is_ok_and(|pk| {
            state.active_devices().contains_key(&pk) && !state.revoked_pubkeys().contains(&pk)
        });
        if !active && (rec.state != WakeBindingState::Cleared || rec.secrets.is_some()) {
            rec.clear_secrets_and_mark_cleared(now_unix);
            purged_bot_bindings += 1;
        }
    }
    if purged_bot_bindings > 0 {
        write_pen_wakes_locked(root_dir, group_id, &file)?;
    }

    let revoked_published_wakers = collect_revoked_published_wakers(&file, state);
    Ok(WakeAuthorityReconcileReport {
        purged_bot_bindings,
        revoked_published_wakers,
    })
}

/// Acquires exclusive `.state.lock` and runs [`reconcile_wakes_with_authority_locked`].
pub fn reconcile_wakes_with_authority_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    state: &AuthorityState,
) -> Result<WakeAuthorityReconcileReport> {
    let _lock = acquire_state_lock_exclusive(root_dir)?;
    reconcile_wakes_with_authority_locked(root_dir, group_id, state)
}

/// Read-only check returning deduplicated revoked `published_wakers` entries for `group_id`
/// against verified Layer-0 [`AuthorityState`] (zero writes; acquires shared `.state.lock`).
pub fn detect_revoked_published_wakers_readonly(
    root_dir: &Path,
    group_id: &GroupId,
    state: &AuthorityState,
) -> Result<Vec<RevokedPublishedWaker>> {
    let file = load_pen_wakes_readonly(root_dir, group_id)?;
    Ok(collect_revoked_published_wakers(&file, state))
}

/// Loads a secret-free [`PenWakesSummary`] under shared `.state.lock` and immediately
/// drops/zeroizes the underlying [`PenWakesFile`] so [`WakeHookSecrets`] never escape.
pub fn load_pen_wakes_summary_readonly(
    root_dir: &Path,
    group_id: &GroupId,
) -> Result<PenWakesSummary> {
    let file = load_pen_wakes_readonly(root_dir, group_id)?;
    let summary = PenWakesSummary {
        version: file.version,
        last_published_config_seq: file.last_published_config_seq,
        bindings: file
            .bindings
            .iter()
            .map(|(k, rec)| (k.clone(), WakeBindingSummary::from_record(rec)))
            .collect(),
        published_wakers: file.published_wakers.clone(),
    };
    drop(file);
    Ok(summary)
}

/// Allocates and persists the next strictly monotonic publish `config_seq` for this bot in
/// `group_id` under exclusive `.state.lock`.
pub fn allocate_next_publish_config_seq_atomic(
    root_dir: &Path,
    group_id: &GroupId,
) -> Result<u64> {
    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let max_published_waker_seq = file
        .published_wakers
        .iter()
        .map(|pw| pw.config_seq)
        .max()
        .unwrap_or(0);
    let next = file
        .last_published_config_seq
        .max(max_published_waker_seq)
        .checked_add(1)
        .ok_or_else(|| CliError::Config("wake publish config_seq overflow".to_owned()))?;
    file.last_published_config_seq = next;
    write_pen_wakes_locked(root_dir, group_id, &file)?;
    Ok(next)
}

/// Records or updates a secret-free [`PublishedWakerRecord`] on a publishing bot device under
/// exclusive `.state.lock` (Design v2.1 §4.2; reusable by tests and PR 4 `hogman wake publish`).
pub fn record_published_waker_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    waker_device_pubkey: &Ed25519PublicKey,
    config_seq: u64,
    url_host: &str,
    published_at_unix: i64,
) -> Result<PublishedWakerRecord> {
    if config_seq == 0 {
        return Err(CliError::Config(
            "published waker config_seq must be >= 1".to_owned(),
        ));
    }
    let probe = Zeroizing::new(format!("https://{}/", url_host.trim()));
    let parsed = validate_webhook_url(&probe).map_err(|err| CliError::Config(err.to_string()))?;
    let normalized_host = parsed.url_host.clone();
    let waker_hex = waker_device_pubkey.to_hex();

    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    file.last_published_config_seq = file.last_published_config_seq.max(config_seq);

    if let Some(existing) = file
        .published_wakers
        .iter_mut()
        .find(|pw| pw.waker_device_pubkey_hex == waker_hex && pw.url_host == normalized_host)
    {
        existing.config_seq = existing.config_seq.max(config_seq);
        existing.published_at_unix = published_at_unix;
        let out = existing.clone();
        write_pen_wakes_locked(root_dir, group_id, &file)?;
        return Ok(out);
    }

    if file.published_wakers.len() >= MAX_PUBLISHED_WAKERS_PER_PEN {
        return Err(CliError::Config(format!(
            "pen published_wakers limit ({MAX_PUBLISHED_WAKERS_PER_PEN}) reached"
        )));
    }

    let entry = PublishedWakerRecord {
        waker_device_pubkey_hex: waker_hex,
        config_seq,
        url_host: normalized_host,
        published_at_unix,
    };
    file.published_wakers.push(entry.clone());
    write_pen_wakes_locked(root_dir, group_id, &file)?;
    Ok(entry)
}

/// Removes `published_wakers` entries matching `waker_pubkeys` under exclusive `.state.lock`,
/// preserving `last_published_config_seq` and local `bindings`.
pub fn remove_published_wakers_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    waker_pubkeys: &[Ed25519PublicKey],
) -> Result<usize> {
    if waker_pubkeys.is_empty() {
        return Ok(0);
    }
    let remove_hex: BTreeSet<String> = waker_pubkeys.iter().map(Ed25519PublicKey::to_hex).collect();

    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let max_published_seq = file
        .published_wakers
        .iter()
        .map(|pw| pw.config_seq)
        .max()
        .unwrap_or(0);
    let before = file.published_wakers.len();
    file.published_wakers
        .retain(|pw| !remove_hex.contains(&pw.waker_device_pubkey_hex));
    let removed = before.saturating_sub(file.published_wakers.len());
    if removed > 0 {
        file.last_published_config_seq = file.last_published_config_seq.max(max_published_seq);
        if file.bindings.is_empty()
            && file.published_wakers.is_empty()
            && file.last_published_config_seq == 0
        {
            wipe_pen_wakes_file_locked(root_dir, group_id)?;
        } else {
            write_pen_wakes_locked(root_dir, group_id, &file)?;
        }
    }
    Ok(removed)
}

/// Collects deduplicated revoked `published_wakers` against verified Layer-0 [`AuthorityState`]
/// and removes them from `file.published_wakers` under exclusive `.state.lock`, preserving
/// `last_published_config_seq` and local `bindings`.
pub fn prune_revoked_published_wakers_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    state: &AuthorityState,
) -> Result<Vec<RevokedPublishedWaker>> {
    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    let revoked = collect_revoked_published_wakers(&file, state);
    if revoked.is_empty() {
        return Ok(Vec::new());
    }
    let max_published_seq = file
        .published_wakers
        .iter()
        .map(|pw| pw.config_seq)
        .max()
        .unwrap_or(0);
    let revoked_hex: BTreeSet<&str> = revoked
        .iter()
        .map(|rw| rw.waker_device_pubkey_hex.as_str())
        .collect();
    file.published_wakers
        .retain(|pw| !revoked_hex.contains(pw.waker_device_pubkey_hex.as_str()));
    file.last_published_config_seq = file.last_published_config_seq.max(max_published_seq);
    if file.bindings.is_empty()
        && file.published_wakers.is_empty()
        && file.last_published_config_seq == 0
    {
        wipe_pen_wakes_file_locked(root_dir, group_id)?;
    } else {
        write_pen_wakes_locked(root_dir, group_id, &file)?;
    }
    Ok(revoked)
}

/// Removes all local wake bindings in `group_id` under exclusive `.state.lock`:
/// - Deletes `LocalManual` bindings with `last_seen_config_seq == 0` outright.
/// - Zero-wipes secrets and marks `Cleared` (preserving `last_seen_config_seq`) for
///   `PeerPublished` / nonzero-seq bindings.
/// - Preserves `published_wakers` and `last_published_config_seq`, wiping `wakes.json` iff
///   `bindings`, `published_wakers`, and `last_published_config_seq` are all empty/zero.
pub fn remove_all_wake_bindings_atomic(
    root_dir: &Path,
    group_id: &GroupId,
    now_unix: i64,
) -> Result<usize> {
    let _lock = acquire_state_lock_exclusive(root_dir)?;
    let mut file = read_pen_wakes_locked(root_dir, group_id)?;
    if file.bindings.is_empty() {
        return Ok(0);
    }

    let delete_keys: Vec<String> = file
        .bindings
        .iter()
        .filter(|(_, rec)| {
            rec.source == WakeBindingSource::LocalManual && rec.last_seen_config_seq == 0
        })
        .map(|(k, _)| k.clone())
        .collect();

    let mut removed_count = 0usize;
    let mut mutated = false;

    for key in delete_keys {
        if let Some(mut removed) = file.bindings.remove(&key) {
            removed.zeroize();
            removed_count += 1;
            mutated = true;
        }
    }

    for rec in file.bindings.values_mut() {
        let was_active = rec.state != WakeBindingState::Cleared || rec.secrets.is_some();
        if was_active {
            rec.source = WakeBindingSource::PeerPublished;
            rec.clear_secrets_and_mark_cleared(now_unix);
            removed_count += 1;
            mutated = true;
        }
    }

    if mutated {
        if file.bindings.is_empty()
            && file.published_wakers.is_empty()
            && file.last_published_config_seq == 0
        {
            wipe_pen_wakes_file_locked(root_dir, group_id)?;
        } else {
            write_pen_wakes_locked(root_dir, group_id, &file)?;
        }
    }

    Ok(removed_count)
}

/// Wipes secrets and transitions to `Cleared` (preserving `last_seen_config_seq`) for every
/// stored binding whose `bot_device_pubkey` is not in `state.active_devices()` or appears in
/// `state.revoked_pubkeys()`.
///
/// Caller MUST already hold an exclusive advisory lock on `<root_dir>/.state.lock`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn purge_revoked_bot_wakes_locked(
    root_dir: &Path,
    group_id: &GroupId,
    state: &AuthorityState,
) -> Result<usize> {
    Ok(reconcile_wakes_with_authority_locked(root_dir, group_id, state)?.purged_bot_bindings)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hogman_dag::pobox::{
        WAKE_CONFIG_VERSION, WAKE_DEFAULT_MAX_PER_DAY, WAKE_DEFAULT_MIN_INTERVAL_SECS,
        WakeUpsertConfig,
    };
    use hogman_dag::{
        AuthorityState, Ed25519SecretKey, Ed25519Signature, EntryHash, HybridKemKeyPair,
    };
    use url::Url;

    use super::WakeErrorClass;
    use crate::state::{ClientStore, PenClientRecord};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(prefix: &str) -> PathBuf {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hogman-wakes-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn seed_pen(root_dir: &Path, group_id: GroupId, status: PenLifecycleStatus) -> ClientStore {
        let mut store = ClientStore::open(root_dir.to_path_buf()).unwrap();
        let owner_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let mut rec = PenClientRecord::new_active(
            group_id,
            EntryHash([0x11; 32]),
            "wake-test-pen".to_owned(),
            "hogman.example".to_owned(),
            dev_pk,
            owner_pk,
            rec_pk,
            1,
            1,
            1,
            1,
            EntryHash([0x11; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            None,
        );
        rec.status = status;
        store.upsert_pen(rec).unwrap();
        store
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_upsert(
        group_id: GroupId,
        bot_sk: &Ed25519SecretKey,
        waker_pk: Ed25519PublicKey,
        config_seq: u64,
        target_url: &str,
        authorization: Option<&str>,
        min_interval_secs: u32,
        max_per_day: u32,
        expires_at_unix: Option<i64>,
    ) -> SignedWakeConfig {
        let mut cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id,
            bot_device_pubkey: bot_sk.public_key(),
            waker_device_pubkey: waker_pk,
            config_seq,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: target_url.to_owned(),
                authorization: authorization.map(str::to_owned),
                accept: Some("application/json".to_owned()),
                static_body: br#"{"wake":"ping"}"#.to_vec(),
                min_interval_secs,
                max_per_day,
                expires_at_unix,
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        cfg.sign(bot_sk).unwrap();
        cfg
    }

    fn make_signed_clear(
        group_id: GroupId,
        bot_sk: &Ed25519SecretKey,
        waker_pk: Ed25519PublicKey,
        config_seq: u64,
    ) -> SignedWakeConfig {
        let mut cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id,
            bot_device_pubkey: bot_sk.public_key(),
            waker_device_pubkey: waker_pk,
            config_seq,
            action: WakeAction::Clear,
            sig: Ed25519Signature([0u8; 64]),
        };
        cfg.sign(bot_sk).unwrap();
        cfg
    }

    #[test]
    fn secrets_debug_redacts_all_canaries_and_zeroize_clears_buffers() {
        let mut secrets = WakeHookSecrets {
            target_url: "https://hooks.redacted.example/v1/secret-path-01?tok=secret-q-02"
                .to_owned(),
            authorization: Some("Bearer wake-test-canary-token-01".to_owned()),
            accept: Some("application/vnd.secret-accept+json".to_owned()),
            static_body: br#"{"trigger":"secret-body-canary-03"}"#.to_vec(),
        };
        let dbg = format!("{secrets:?}");
        for canary in [
            "hooks.redacted.example",
            "secret-path-01",
            "secret-q-02",
            "wake-test-canary-token-01",
            "secret-accept",
            "secret-body-canary-03",
        ] {
            assert!(!dbg.contains(canary), "Debug leaked {canary:?}: {dbg}");
        }
        secrets.zeroize();
        assert!(secrets.target_url.is_empty());
        assert!(secrets.authorization.is_none());
        assert!(secrets.accept.is_none());
        assert!(secrets.static_body.is_empty());
    }

    #[test]
    fn file_permissions_0600_and_symlink_refusal() {
        let root = temp_state_dir("perms");
        let gid = GroupId([0x21; 32]);
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let waker_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let now = 1_760_000_000i64;

        let cfg = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            1,
            "https://hooks.perms.example/v1/trigger",
            Some("Bearer wake-test-canary-token-01"),
            WAKE_DEFAULT_MIN_INTERVAL_SECS,
            WAKE_DEFAULT_MAX_PER_DAY,
            None,
        );
        let res = ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_sk.public_key().as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &cfg,
        )
        .unwrap();
        assert!(matches!(res, WakeIngestResult::Applied(_)));

        let path = pen_wakes_file_path(&root, &gid);
        assert!(path.exists(), "wakes.json must exist after ingest");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600, "wakes.json must have 0600 permissions");

            // Unsafe mode 0644 must fail closed on read.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_pen_wakes_readonly(&root, &gid).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

            // Replace wakes.json with symlink -> must fail closed on read and write.
            fs::remove_file(&path).unwrap();
            let decoy = root.join("decoy.json");
            fs::write(&decoy, b"{}").unwrap();
            symlink(&decoy, &path).unwrap();
            assert!(load_pen_wakes_readonly(&root, &gid).is_err());
            assert!(
                set_local_manual_wake_atomic(
                    &root,
                    &gid,
                    &bot_sk.public_key(),
                    LocalManualWakeInput {
                        secrets: WakeHookSecrets {
                            target_url: "https://hooks.perms.example/v1/manual".to_owned(),
                            authorization: None,
                            accept: None,
                            static_body: br#"{}"#.to_vec(),
                        },
                        min_interval_secs: 60,
                        max_per_day: 100,
                        expires_at_unix: None,
                    },
                    now,
                )
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn default_expiry_bounded_to_365_days_for_peer_and_local_manual() {
        let root = temp_state_dir("expiry");
        let gid = GroupId([0x22; 32]);
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);
        let peer_bot = Ed25519SecretKey::generate().unwrap();
        let manual_bot = Ed25519SecretKey::generate().unwrap().public_key();
        let waker_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let now = 1_760_000_000i64;

        let cfg = make_signed_upsert(
            gid,
            &peer_bot,
            waker_pk,
            1,
            "https://hooks.expiry.example/v1/peer",
            None,
            60,
            100,
            None,
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *peer_bot.public_key().as_bytes(),
            [2u8; POBOX_ID_LEN],
            now,
            now,
            &cfg,
        )
        .unwrap();

        let manual = set_local_manual_wake_atomic(
            &root,
            &gid,
            &manual_bot,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: "https://hooks.expiry.example/v1/manual".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 100,
                expires_at_unix: None,
            },
            now,
        )
        .unwrap();

        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        let peer_rec = &loaded.bindings[&peer_bot.public_key().to_hex()];
        assert_eq!(
            peer_rec.expires_at_unix,
            Some(now + MAX_WAKE_CONFIG_TTL_SECS),
            "peer-published None expiry MUST default to now + 365 days"
        );
        assert_eq!(
            manual.expires_at_unix,
            Some(now + MAX_WAKE_CONFIG_TTL_SECS),
            "local-manual None expiry MUST default to now + 365 days"
        );

        // Once 365 days elapse, slot reservation MUST refuse with Expired.
        let expired_res = reserve_wake_slot_atomic(
            &root,
            &gid,
            &manual_bot,
            now + MAX_WAKE_CONFIG_TTL_SECS,
            false,
        )
        .unwrap();
        assert!(matches!(
            expired_res,
            WakeSlotReservation::Rejected(WakeSlotRejection::Expired)
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn full_state_machine_rotation_reconsent_clear_and_local_manual_conflict() {
        let root = temp_state_dir("fsm");
        let gid = GroupId([0x23; 32]);
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let bot_pk = bot_sk.public_key();
        let waker_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let now = 1_760_000_000i64;

        // 1. Initial Upsert -> PendingConsent (never auto-fires).
        let cfg1 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            1,
            "https://hooks.alpha.example/v1/path-a",
            Some("Bearer wake-test-canary-token-01"),
            120,
            50,
            Some(now + 86_400),
        );
        let r1 = ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &cfg1,
        )
        .unwrap();
        assert!(matches!(
            r1,
            WakeIngestResult::Applied(WakeIngestApplied {
                new_state: WakeBindingState::PendingConsent,
                path_changed: false,
                ..
            })
        ));
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, now, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::NotTrusted(
                WakeBindingState::PendingConsent
            ))
        ));

        // Duplicate msg_id -> Duplicate.
        assert_eq!(
            ingest_signed_wake_config_atomic(
                &root,
                &gid,
                *bot_pk.as_bytes(),
                [1u8; POBOX_ID_LEN],
                now,
                now,
                &cfg1,
            )
            .unwrap(),
            WakeIngestResult::Duplicate
        );

        // LocalManual cannot silently overwrite active PeerPublished.
        assert!(
            set_local_manual_wake_atomic(
                &root,
                &gid,
                &bot_pk,
                LocalManualWakeInput {
                    secrets: WakeHookSecrets {
                        target_url: "https://hooks.manual.example/v1/x".to_owned(),
                        authorization: None,
                        accept: None,
                        static_body: br#"{}"#.to_vec(),
                    },
                    min_interval_secs: 60,
                    max_per_day: 10,
                    expires_at_unix: None,
                },
                now,
            )
            .is_err()
        );

        // 2. Trust with wrong expected_host fails closed; right host transitions to Trusted.
        assert!(
            trust_wake_binding_atomic(&root, &gid, &bot_pk, "wrong.example", None, None, now)
                .is_err()
        );
        let trusted = trust_wake_binding_atomic(
            &root,
            &gid,
            &bot_pk,
            "hooks.alpha.example",
            Some(180),
            Some(20),
            now,
        )
        .unwrap();
        assert_eq!(trusted.state, WakeBindingState::Trusted);
        assert_eq!(trusted.effective_min_interval_secs(), 180);
        assert_eq!(trusted.effective_max_per_day(), 20);
        let orig_fp = trusted.trusted_path_fp.clone().unwrap();

        // 3. Same-host rotation with new path & looser bot caps preserves Trusted + stricter local
        //    caps and sets path_changed_at_unix.
        let cfg2 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            2,
            "https://hooks.alpha.example/v2/path-b",
            Some("Bearer wake-test-canary-token-02"),
            30,
            500,
            Some(now + 86_400),
        );
        let r2 = ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [2u8; POBOX_ID_LEN],
            now + 10,
            now + 10,
            &cfg2,
        )
        .unwrap();
        assert!(matches!(
            r2,
            WakeIngestResult::Applied(WakeIngestApplied {
                new_state: WakeBindingState::Trusted,
                path_changed: true,
                ..
            })
        ));
        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        let rec2 = &loaded.bindings[&bot_pk.to_hex()];
        assert_eq!(rec2.effective_min_interval_secs(), 180);
        assert_eq!(rec2.effective_max_per_day(), 20);
        assert_eq!(rec2.trusted_path_fp.as_deref(), Some(orig_fp.as_str()));
        assert_ne!(rec2.current_path_fp.as_deref(), Some(orig_fp.as_str()));
        assert_eq!(rec2.path_changed_at_unix, Some(now + 10));

        // 4. Stale config_seq (seq 2 again with new msg_id) -> RejectedStaleSeq.
        assert_eq!(
            ingest_signed_wake_config_atomic(
                &root,
                &gid,
                *bot_pk.as_bytes(),
                [20u8; POBOX_ID_LEN],
                now + 11,
                now + 11,
                &cfg2,
            )
            .unwrap(),
            WakeIngestResult::RejectedStaleSeq
        );

        // 5. Host change -> ReconsentRequired (blocks dispatch until re-trusted).
        let cfg3 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            3,
            "https://hooks.beta.example/v1/path-c",
            None,
            60,
            100,
            Some(now + 86_400),
        );
        let r3 = ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [3u8; POBOX_ID_LEN],
            now + 20,
            now + 20,
            &cfg3,
        )
        .unwrap();
        assert!(matches!(
            r3,
            WakeIngestResult::Applied(WakeIngestApplied {
                new_state: WakeBindingState::ReconsentRequired,
                ..
            })
        ));
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, now + 20, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::NotTrusted(
                WakeBindingState::ReconsentRequired
            ))
        ));

        // 6. Clear wipes secrets and preserves last_seen_config_seq = 4 anti-replay floor.
        let cfg4 = make_signed_clear(gid, &bot_sk, waker_pk, 4);
        let r4 = ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [4u8; POBOX_ID_LEN],
            now + 30,
            now + 30,
            &cfg4,
        )
        .unwrap();
        assert!(matches!(
            r4,
            WakeIngestResult::Applied(WakeIngestApplied {
                new_state: WakeBindingState::Cleared,
                is_clear: true,
                ..
            })
        ));
        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        let rec4 = &loaded.bindings[&bot_pk.to_hex()];
        assert!(rec4.secrets.is_none());
        assert_eq!(rec4.last_seen_config_seq, 4);

        // Replay of older seq 3 after Clear is rejected.
        assert_eq!(
            ingest_signed_wake_config_atomic(
                &root,
                &gid,
                *bot_pk.as_bytes(),
                [30u8; POBOX_ID_LEN],
                now + 35,
                now + 35,
                &cfg3,
            )
            .unwrap(),
            WakeIngestResult::RejectedStaleSeq
        );

        // 7. LocalManual binding rejects incoming peer-published WakeConfig with conflict.
        let manual_bot = Ed25519SecretKey::generate().unwrap();
        set_local_manual_wake_atomic(
            &root,
            &gid,
            &manual_bot.public_key(),
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: "https://hooks.manual.example/v1/only".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 5,
                expires_at_unix: None,
            },
            now + 40,
        )
        .unwrap();
        let conflict_cfg = make_signed_upsert(
            gid,
            &manual_bot,
            waker_pk,
            1,
            "https://hooks.peer.example/v1/offer",
            None,
            60,
            100,
            Some(now + 86_400),
        );
        assert_eq!(
            ingest_signed_wake_config_atomic(
                &root,
                &gid,
                *manual_bot.public_key().as_bytes(),
                [40u8; POBOX_ID_LEN],
                now + 41,
                now + 41,
                &conflict_cfg,
            )
            .unwrap(),
            WakeIngestResult::RejectedLocalManualConflict
        );

        // Removing LocalManual deletes entry completely (since seq == 0).
        assert!(
            remove_wake_binding_atomic(&root, &gid, &manual_bot.public_key(), now + 45).unwrap()
        );
        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        assert!(!loaded.bindings.contains_key(&manual_bot.public_key().to_hex()));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn slot_reservation_pen_status_cooldown_utc_daily_reset_and_circuit_breaker() {
        let root = temp_state_dir("breaker");
        let gid = GroupId([0x24; 32]);
        let mut store = seed_pen(&root, gid, PenLifecycleStatus::Active);
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let bot_pk = bot_sk.public_key();
        let waker_pk = Ed25519SecretKey::generate().unwrap().public_key();
        // Start right at UTC day boundary + 100s.
        let day0 = 20_000i64 * 86_400 + 100;

        let cfg1 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            1,
            "https://hooks.breaker.example/v1/hook",
            None,
            60,
            2,
            Some(day0 + 10 * 86_400),
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [1u8; POBOX_ID_LEN],
            day0,
            day0,
            &cfg1,
        )
        .unwrap();
        trust_wake_binding_atomic(&root, &gid, &bot_pk, "hooks.breaker.example", None, None, day0)
            .unwrap();

        // 1. Reserve 1st slot -> succeeds; immediate 2nd slot -> Cooldown.
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day0, false).unwrap(),
            WakeSlotReservation::Reserved(_)
        ));
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day0 + 30, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown { retry_after_unix })
                if retry_after_unix == day0 + 60
        ));

        // 2. Reserve 2nd slot after cooldown -> hits daily cap (2/2).
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day0 + 60, false).unwrap(),
            WakeSlotReservation::Reserved(_)
        ));
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day0 + 200, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::DailyCapReached {
                daily_count: 2,
                max_per_day: 2
            })
        ));

        // 3. Next UTC day resets daily_count to 0!
        let day1 = 20_001i64 * 86_400 + 10;
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day1, false).unwrap(),
            WakeSlotReservation::Reserved(_)
        ));

        // 4. Pen Frozen / Quarantined MUST block slot reservation even while wakes.json is intact.
        store
            .mutate_pen_atomic(&gid, |rec| {
                rec.status = PenLifecycleStatus::Frozen { equiv_seq: 5 };
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day1 + 120, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::PenNotActive)
        ));
        // Simulate RotateOwner advancing owner_epoch back to Active.
        store
            .mutate_pen_atomic(&gid, |rec| {
                rec.owner_epoch += 1;
                rec.min_owner_epoch = rec.owner_epoch;
                rec.status = PenLifecycleStatus::Active;
                Ok(())
            })
            .unwrap();
        // Also verify Quarantined blocks slot reservation on a separate pen.
        let gid_q = GroupId([0x29; 32]);
        let _store_q = seed_pen(
            &root,
            gid_q,
            PenLifecycleStatus::Quarantined {
                reason: "revoked".to_owned(),
                revoked_at_seq: Some(2),
                webview_cache_purged: true,
            },
        );
        set_local_manual_wake_atomic(
            &root,
            &gid_q,
            &bot_pk,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: "https://hooks.quarantined.example/v1/hook".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 10,
                expires_at_unix: None,
            },
            day1,
        )
        .unwrap();
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid_q, &bot_pk, day1 + 120, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::PenNotActive)
        ));

        // 5. HTTP 429 extends next_allowed_at_unix WITHOUT incrementing consecutive_4xx.
        let r429 = record_wake_result_atomic(
            &root,
            &gid,
            &bot_pk,
            &WakeHttpOutcome::HttpStatus {
                status: 429,
                retry_after_secs: Some(300),
                latency_ms: 15,
            },
            day1 + 120,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r429.new_state, WakeBindingState::Trusted);
        assert!(!r429.circuit_breaker_tripped);
        assert_eq!(r429.next_allowed_at_unix, day1 + 420);
        let rec = &load_pen_wakes_readonly(&root, &gid).unwrap().bindings[&bot_pk.to_hex()];
        assert_eq!(rec.consecutive_4xx, 0);

        // 6. 3x consecutive non-429 4xx trips PausedCircuitBreaker.
        for i in 0..3 {
            let res = record_wake_result_atomic(
                &root,
                &gid,
                &bot_pk,
                &WakeHttpOutcome::HttpStatus {
                    status: 401,
                    retry_after_secs: None,
                    latency_ms: 10,
                },
                day1 + 500 + i,
            )
            .unwrap()
            .unwrap();
            if i < 2 {
                assert_eq!(res.new_state, WakeBindingState::Trusted);
                assert!(!res.circuit_breaker_tripped);
            } else {
                assert_eq!(res.new_state, WakeBindingState::PausedCircuitBreaker);
                assert!(res.circuit_breaker_tripped);
            }
        }
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day1 + 1000, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::NotTrusted(
                WakeBindingState::PausedCircuitBreaker
            ))
        ));

        // 7. Same-host rotation from PausedCircuitBreaker transitions -> HalfOpenProbe!
        let day2 = 20_002i64 * 86_400 + 10;
        let cfg2 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            2,
            "https://hooks.breaker.example/v2/rotated",
            Some("Bearer wake-test-canary-token-02"),
            60,
            10,
            Some(day2 + 10 * 86_400),
        );
        let rot = ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [2u8; POBOX_ID_LEN],
            day2,
            day2,
            &cfg2,
        )
        .unwrap();
        assert!(matches!(
            rot,
            WakeIngestResult::Applied(WakeIngestApplied {
                previous_state: Some(WakeBindingState::PausedCircuitBreaker),
                new_state: WakeBindingState::HalfOpenProbe,
                ..
            })
        ));

        // Single-shot half-open lock: 1st reservation succeeds, concurrent 2nd fails HalfOpenBusy.
        let probe = reserve_wake_slot_atomic(&root, &gid, &bot_pk, day2, false).unwrap();
        assert!(matches!(
            probe,
            WakeSlotReservation::Reserved(ref r) if r.is_half_open_probe
        ));
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day2 + 120, false).unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::HalfOpenBusy)
        ));

        // Any failure on HalfOpenProbe (even HTTP 429!) immediately re-trips PausedCircuitBreaker.
        let retrip = record_wake_result_atomic(
            &root,
            &gid,
            &bot_pk,
            &WakeHttpOutcome::HttpStatus {
                status: 429,
                retry_after_secs: Some(60),
                latency_ms: 12,
            },
            day2 + 1,
        )
        .unwrap()
        .unwrap();
        assert_eq!(retrip.new_state, WakeBindingState::PausedCircuitBreaker);
        assert!(retrip.circuit_breaker_tripped);

        // Next same-host rotation grants fresh HalfOpenProbe; 2xx restores Trusted!
        let day3 = 20_003i64 * 86_400 + 10;
        let cfg3 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_pk,
            3,
            "https://hooks.breaker.example/v3/working",
            Some("Bearer wake-test-canary-token-03"),
            60,
            10,
            Some(day3 + 10 * 86_400),
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [3u8; POBOX_ID_LEN],
            day3,
            day3,
            &cfg3,
        )
        .unwrap();
        assert!(matches!(
            reserve_wake_slot_atomic(&root, &gid, &bot_pk, day3, false).unwrap(),
            WakeSlotReservation::Reserved(_)
        ));
        let restored = record_wake_result_atomic(
            &root,
            &gid,
            &bot_pk,
            &WakeHttpOutcome::HttpStatus {
                status: 204,
                retry_after_secs: None,
                latency_ms: 8,
            },
            day3 + 1,
        )
        .unwrap()
        .unwrap();
        assert_eq!(restored.new_state, WakeBindingState::Trusted);
        assert!(!restored.circuit_breaker_tripped);

        // 8. 10x consecutive 5xx / WakeErrorClass (incl. RedirectBlocked) trips PausedCircuitBreaker.
        for i in 0..10 {
            let outcome = if i % 2 == 0 {
                WakeHttpOutcome::HttpStatus {
                    status: 503,
                    retry_after_secs: None,
                    latency_ms: 20,
                }
            } else {
                WakeHttpOutcome::Error {
                    class: WakeErrorClass::RedirectBlocked,
                    latency_ms: 20,
                }
            };
            let res = record_wake_result_atomic(&root, &gid, &bot_pk, &outcome, day3 + 100 + i)
                .unwrap()
                .unwrap();
            if i < 9 {
                assert_eq!(res.new_state, WakeBindingState::Trusted);
            } else {
                assert_eq!(res.new_state, WakeBindingState::PausedCircuitBreaker);
                assert!(res.circuit_breaker_tripped);
            }
        }

        // Manual test on PausedCircuitBreaker IS allowed, and 2xx clears the breaker!
        let day4 = 20_004i64 * 86_400 + 10;
        let test_res = reserve_wake_slot_atomic(&root, &gid, &bot_pk, day4, true).unwrap();
        assert!(matches!(
            test_res,
            WakeSlotReservation::Reserved(ref r) if r.is_manual_test
        ));
        let cleared = record_wake_result_atomic(
            &root,
            &gid,
            &bot_pk,
            &WakeHttpOutcome::HttpStatus {
                status: 200,
                retry_after_secs: None,
                latency_ms: 5,
            },
            day4 + 1,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cleared.new_state, WakeBindingState::Trusted);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn purge_revoked_bot_wakes_wipes_revoked_secrets_and_preserves_seq_floor() {
        use hogman_dag::{
            AddDeviceOp, DirectorySnapshot, GeneratedRecoveryBundle, GenesisOp, LogOp,
            MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
            compute_key_commit, encrypt_directory, sign_device_pop,
            sign_genesis_freshness_attestation, wrap_gmk,
        };

        let root = temp_state_dir("purge");
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let active_bot_sk = Ed25519SecretKey::generate().unwrap();
        let revoked_bot_sk = Ed25519SecretKey::generate().unwrap();
        let waker_sk = Ed25519SecretKey::generate().unwrap();
        let active_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let revoked_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let waker_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let gmk1 = hogman_dag::Gmk::from_bytes([0x55; 32]);
        let now = 1_760_000_000i64;

        let mut dir = DirectorySnapshot {
            pen_name: "Wake Purge Pen".to_owned(),
            pen_slug: "wake-purge-pen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            waker_sk.public_key(),
            MemberProfile {
                handle: "waker".to_owned(),
                device_name: "waker-box".to_owned(),
                member_id: None,
            },
        );
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: waker_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: waker_ek.clone(),
                initial_device_pop: sign_device_pop(&waker_sk, &gid, &waker_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &waker_ek,
                    &gid,
                    1,
                    1,
                    &waker_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
                directory: encrypt_directory(&gmk1, &gid, 1, 1, 1, &owner_sk.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        for (bot_sk, bot_ek) in [(&active_bot_sk, &active_ek), (&revoked_bot_sk, &revoked_ek)] {
            let add_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: bot_sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: bot_ek.clone(),
                    device_pop: sign_device_pop(bot_sk, &gid, bot_ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk1, bot_ek, &gid, 1, 1, &bot_sk.public_key()).unwrap(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(add_entry, None).unwrap();
        }

        let gmk2 = hogman_dag::Gmk::from_bytes([0x66; 32]);
        let revoke_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: revoked_bot_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&gid, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(&gmk2, &gid, 1, 2, 2, &owner_sk.public_key(), &dir)
                    .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(revoke_entry, None).unwrap();

        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);

        let active_cfg = make_signed_upsert(
            gid,
            &active_bot_sk,
            waker_sk.public_key(),
            5,
            "https://hooks.active.example/v1/ok",
            Some("Bearer wake-test-canary-token-01"),
            60,
            100,
            None,
        );
        let revoked_cfg = make_signed_upsert(
            gid,
            &revoked_bot_sk,
            waker_sk.public_key(),
            7,
            "https://hooks.revoked.example/v1/secret-revoked-path",
            Some("Bearer wake-test-canary-token-99"),
            60,
            100,
            None,
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *active_bot_sk.public_key().as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &active_cfg,
        )
        .unwrap();
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *revoked_bot_sk.public_key().as_bytes(),
            [2u8; POBOX_ID_LEN],
            now,
            now,
            &revoked_cfg,
        )
        .unwrap();

        let purged = {
            let _lock = acquire_state_lock_exclusive(&root).unwrap();
            purge_revoked_bot_wakes_locked(&root, &gid, &state).unwrap()
        };
        assert_eq!(purged, 1);

        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        let active_rec = &loaded.bindings[&active_bot_sk.public_key().to_hex()];
        assert!(active_rec.secrets.is_some());
        assert_eq!(active_rec.state, WakeBindingState::PendingConsent);

        let revoked_rec = &loaded.bindings[&revoked_bot_sk.public_key().to_hex()];
        assert!(revoked_rec.secrets.is_none());
        assert_eq!(revoked_rec.state, WakeBindingState::Cleared);
        assert_eq!(revoked_rec.last_seen_config_seq, 7);

        let raw = fs::read_to_string(pen_wakes_file_path(&root, &gid)).unwrap();
        assert!(!raw.contains("secret-revoked-path"));
        assert!(!raw.contains("wake-test-canary-token-99"));

        let _ = fs::remove_dir_all(&root);
    }

    fn build_authority_fixture(
        now: i64,
    ) -> (
        GroupId,
        Ed25519SecretKey,
        hogman_dag::GeneratedRecoveryBundle,
        Ed25519SecretKey,
        Ed25519SecretKey,
        Ed25519SecretKey,
        AuthorityState,
    ) {
        use hogman_dag::{
            AddDeviceOp, DirectorySnapshot, GeneratedRecoveryBundle, GenesisOp, LogOp,
            MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
        };

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let waker_sk = Ed25519SecretKey::generate().unwrap();
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let other_sk = Ed25519SecretKey::generate().unwrap();
        let waker_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let bot_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let other_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let gmk = hogman_dag::Gmk::from_bytes([0x44; 32]);
        let mut dir = DirectorySnapshot {
            pen_name: "Wake Modes Pen".to_owned(),
            pen_slug: "wake-modes-pen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            waker_sk.public_key(),
            MemberProfile {
                handle: "waker".to_owned(),
                device_name: "waker-box".to_owned(),
                member_id: None,
            },
        );
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: waker_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: waker_ek.clone(),
                initial_device_pop: sign_device_pop(&waker_sk, &gid, &waker_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &waker_ek,
                    &gid,
                    1,
                    1,
                    &waker_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &owner_sk.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        for (sk, ek) in [(&bot_sk, &bot_ek), (&other_sk, &other_ek)] {
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(sk, &gid, ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk, ek, &gid, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(add, None).unwrap();
        }
        (gid, owner_sk, rec_bundle, waker_sk, bot_sk, other_sk, state)
    }

    #[test]
    fn reserve_with_authority_enforces_modes_coalescing_retry_and_tamper_guards() {
        let root = temp_state_dir("modes");
        let now = 1_760_000_000i64;
        let (gid, _owner_sk, _rec, waker_sk, bot_sk, _other_sk, state) =
            build_authority_fixture(now);
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);

        let cfg = make_signed_upsert(
            gid,
            &bot_sk,
            waker_sk.public_key(),
            1,
            "https://hooks.modes.example/v1/trigger",
            Some("Bearer wake-test-canary-token-01"),
            60,
            3,
            Some(now + 86_400),
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_sk.public_key().as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &cfg,
        )
        .unwrap();
        trust_wake_binding_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            "hooks.modes.example",
            Some(60),
            Some(3),
            now,
        )
        .unwrap();

        // 1. Mismatched group_id fails closed BEFORE touching wakes.json.
        let wrong_gid = GroupId([0xee; 32]);
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &wrong_gid,
                &state,
                &bot_sk.public_key(),
                now,
                WakeSlotMode::Daemon,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::PenNotActive)
        ));

        // 2. Unknown/inactive bot rejected with BotNotActive.
        let unknown_bot = Ed25519SecretKey::generate().unwrap().public_key();
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &unknown_bot,
                now,
                WakeSlotMode::Daemon,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::BotNotActive)
        ));

        // 3. DaemonTrailing refuses when pending_trailing_wake == false.
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now,
                WakeSlotMode::DaemonTrailing,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::NoTrailingPending)
        ));

        // 4. First Daemon reserve succeeds (daily_count=1, next_allowed = now + 60).
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now,
                WakeSlotMode::Daemon,
            )
            .unwrap(),
            WakeSlotReservation::Reserved(_)
        ));

        // 5. Standalone and ManualTest on cooldown NEVER set pending_trailing_wake.
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 5,
                WakeSlotMode::Standalone,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown { retry_after_unix })
                if retry_after_unix == now + 60
        ));
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 5,
                WakeSlotMode::ManualTest,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown { .. })
        ));
        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        assert!(!loaded.bindings[&bot_sk.public_key().to_hex()].pending_trailing_wake);

        // 6. Daemon on cooldown atomically sets pending_trailing_wake = true.
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 10,
                WakeSlotMode::Daemon,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown { retry_after_unix })
                if retry_after_unix == now + 60
        ));
        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        assert!(loaded.bindings[&bot_sk.public_key().to_hex()].pending_trailing_wake);

        // 7. DaemonRetry bypasses cooldown once on Trusted, increments daily_count (=2),
        //    and advances next_allowed_at_unix = max(existing, now + min_interval).
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 30,
                WakeSlotMode::DaemonRetry,
            )
            .unwrap(),
            WakeSlotReservation::Reserved(_)
        ));
        let loaded = load_pen_wakes_readonly(&root, &gid).unwrap();
        let rec = &loaded.bindings[&bot_sk.public_key().to_hex()];
        assert_eq!(rec.daily_count, 2);
        assert_eq!(rec.next_allowed_at_unix, now + 90);
        assert!(!rec.pending_trailing_wake);

        // 8. Re-arm trailing wake during cooldown, then verify DaemonTrailing consumes it once
        //    cooldown elapses (daily_count=3, hitting daily cap).
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 40,
                WakeSlotMode::Daemon,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown { retry_after_unix })
                if retry_after_unix == now + 90
        ));
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 90,
                WakeSlotMode::DaemonTrailing,
            )
            .unwrap(),
            WakeSlotReservation::Reserved(_)
        ));
        // Daily cap (3/3) now blocks even DaemonRetry!
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 91,
                WakeSlotMode::DaemonRetry,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::DailyCapReached {
                daily_count: 3,
                max_per_day: 3,
            })
        ));

        // 9. Pinned host mismatch is checked BEFORE cooldown / setting pending_trailing_wake.
        let mut tampered = load_pen_wakes_readonly(&root, &gid).unwrap();
        let entry = tampered
            .bindings
            .get_mut(&bot_sk.public_key().to_hex())
            .unwrap();
        entry.daily_count = 0;
        entry.pending_trailing_wake = false;
        entry.next_allowed_at_unix = now + 500;
        entry.secrets.as_mut().unwrap().target_url =
            "https://hooks.evil-tampered.example/v1/trigger".to_owned();
        {
            let _lock = acquire_state_lock_exclusive(&root).unwrap();
            write_pen_wakes_locked(&root, &gid, &tampered).unwrap();
        }
        assert!(matches!(
            reserve_wake_slot_with_authority_atomic(
                &root,
                &gid,
                &state,
                &bot_sk.public_key(),
                now + 100,
                WakeSlotMode::Daemon,
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::NotTrusted(
                WakeBindingState::ReconsentRequired
            ))
        ));
        let after_tamper = load_pen_wakes_readonly(&root, &gid).unwrap();
        assert!(
            !after_tamper.bindings[&bot_sk.public_key().to_hex()].pending_trailing_wake,
            "tampered host must fail closed BEFORE mutating pending_trailing_wake"
        );

        // 10. DaemonRetry refuses HalfOpenProbe and PausedCircuitBreaker strictly.
        let mut state_check = after_tamper;
        state_check
            .bindings
            .get_mut(&bot_sk.public_key().to_hex())
            .unwrap()
            .secrets
            .as_mut()
            .unwrap()
            .target_url = "https://hooks.modes.example/v1/trigger".to_owned();
        for non_trusted in [
            WakeBindingState::HalfOpenProbe,
            WakeBindingState::PausedCircuitBreaker,
        ] {
            state_check
                .bindings
                .get_mut(&bot_sk.public_key().to_hex())
                .unwrap()
                .state = non_trusted;
            {
                let _lock = acquire_state_lock_exclusive(&root).unwrap();
                write_pen_wakes_locked(&root, &gid, &state_check).unwrap();
            }
            assert!(matches!(
                reserve_wake_slot_with_authority_atomic(
                    &root,
                    &gid,
                    &state,
                    &bot_sk.public_key(),
                    now + 600,
                    WakeSlotMode::DaemonRetry,
                )
                .unwrap(),
                WakeSlotReservation::Rejected(WakeSlotRejection::NotTrusted(st)) if st == non_trusted
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn record_wake_result_populates_trip_reason_strictly_on_trip() {
        let root = temp_state_dir("trip-reason");
        let now = 1_760_000_000i64;
        let (gid, _owner_sk, _rec, waker_sk, bot_sk, _other_sk, _state) =
            build_authority_fixture(now);
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);

        let cfg = make_signed_upsert(
            gid,
            &bot_sk,
            waker_sk.public_key(),
            1,
            "https://hooks.trip.example/v1/trigger",
            None,
            60,
            100,
            None,
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_sk.public_key().as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &cfg,
        )
        .unwrap();
        trust_wake_binding_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            "hooks.trip.example",
            None,
            None,
            now,
        )
        .unwrap();

        // 1st and 2nd 403 do not trip -> trip_reason == None.
        for i in 1..=2 {
            let r = record_wake_result_atomic(
                &root,
                &gid,
                &bot_sk.public_key(),
                &WakeHttpOutcome::HttpStatus {
                    status: 403,
                    retry_after_secs: None,
                    latency_ms: 5,
                },
                now + i,
            )
            .unwrap()
            .unwrap();
            assert!(!r.circuit_breaker_tripped);
            assert_eq!(r.trip_reason, None);
        }
        // 3rd 403 trips -> trip_reason == Some("consecutive_4xx").
        let r3 = record_wake_result_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            &WakeHttpOutcome::HttpStatus {
                status: 403,
                retry_after_secs: None,
                latency_ms: 5,
            },
            now + 3,
        )
        .unwrap()
        .unwrap();
        assert!(r3.circuit_breaker_tripped);
        assert_eq!(r3.trip_reason, Some("consecutive_4xx"));

        // Additional failure while already PausedCircuitBreaker -> NOT a new trip -> trip_reason == None.
        let r4 = record_wake_result_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            &WakeHttpOutcome::HttpStatus {
                status: 403,
                retry_after_secs: None,
                latency_ms: 5,
            },
            now + 4,
        )
        .unwrap()
        .unwrap();
        assert!(!r4.circuit_breaker_tripped);
        assert_eq!(r4.trip_reason, None);

        // Same-host rotation moves PausedCircuitBreaker -> HalfOpenProbe; single failure -> "half_open_probe_failed".
        let cfg2 = make_signed_upsert(
            gid,
            &bot_sk,
            waker_sk.public_key(),
            2,
            "https://hooks.trip.example/v2/trigger",
            None,
            60,
            100,
            None,
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_sk.public_key().as_bytes(),
            [2u8; POBOX_ID_LEN],
            now + 10,
            now + 10,
            &cfg2,
        )
        .unwrap();
        let probe_fail = record_wake_result_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            &WakeHttpOutcome::Error {
                class: WakeErrorClass::ConnectTimeout,
                latency_ms: 5000,
            },
            now + 11,
        )
        .unwrap()
        .unwrap();
        assert!(probe_fail.circuit_breaker_tripped);
        assert_eq!(probe_fail.trip_reason, Some("half_open_probe_failed"));

        // Re-trust and hit 10 consecutive transient errors -> "consecutive_transient".
        trust_wake_binding_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            "hooks.trip.example",
            None,
            None,
            now + 20,
        )
        .unwrap();
        for i in 1..=9 {
            let r = record_wake_result_atomic(
                &root,
                &gid,
                &bot_sk.public_key(),
                &WakeHttpOutcome::HttpStatus {
                    status: 503,
                    retry_after_secs: None,
                    latency_ms: 5,
                },
                now + 20 + i,
            )
            .unwrap()
            .unwrap();
            assert!(!r.circuit_breaker_tripped);
            assert_eq!(r.trip_reason, None);
        }
        let r10 = record_wake_result_atomic(
            &root,
            &gid,
            &bot_sk.public_key(),
            &WakeHttpOutcome::HttpStatus {
                status: 503,
                retry_after_secs: None,
                latency_ms: 5,
            },
            now + 30,
        )
        .unwrap()
        .unwrap();
        assert!(r10.circuit_breaker_tripped);
        assert_eq!(r10.trip_reason, Some("consecutive_transient"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn record_published_waker_and_reconcile_deduplicates_revoked_wakers() {
        use hogman_dag::{
            DirectorySnapshot, LogOp, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry,
            WrapAlg, compute_key_commit, encrypt_directory, wrap_gmk,
        };

        let root = temp_state_dir("pub-wakers");
        let now = 1_760_000_000i64;
        let (gid, owner_sk, rec_bundle, waker_sk, bot_sk, other_sk, mut state) =
            build_authority_fixture(now);
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);

        // Invalid host rejected fail-closed.
        assert!(
            record_published_waker_atomic(&root, &gid, &other_sk.public_key(), 1, "127.0.0.1", now)
                .is_err()
        );
        // Valid records normalize host and deduplicate same (waker, url_host) advancing config_seq.
        let r1 = record_published_waker_atomic(
            &root,
            &gid,
            &other_sk.public_key(),
            1,
            "Hooks.Bot.Example.",
            now,
        )
        .unwrap();
        assert_eq!(r1.url_host, "hooks.bot.example");
        assert_eq!(r1.config_seq, 1);

        let r2 = record_published_waker_atomic(
            &root,
            &gid,
            &other_sk.public_key(),
            3,
            "hooks.bot.example",
            now + 10,
        )
        .unwrap();
        assert_eq!(r2.config_seq, 3);

        // Active waker also recorded -> should NOT appear in revoked list.
        record_published_waker_atomic(
            &root,
            &gid,
            &waker_sk.public_key(),
            3,
            "hooks.bot.example",
            now + 10,
        )
        .unwrap();

        // While both are active -> 0 revoked wakers.
        assert!(
            detect_revoked_published_wakers_readonly(&root, &gid, &state)
                .unwrap()
                .is_empty()
        );

        // Also store a binding for `other_sk` as a bot so single-lock reconcile proves BOTH purge + detect.
        let other_cfg = make_signed_upsert(
            gid,
            &other_sk,
            waker_sk.public_key(),
            2,
            "https://hooks.other.example/v1/trigger",
            Some("Bearer wake-test-canary-token-08"),
            60,
            100,
            None,
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *other_sk.public_key().as_bytes(),
            [7u8; POBOX_ID_LEN],
            now,
            now,
            &other_cfg,
        )
        .unwrap();

        // Revoke `other_sk` in Layer-0.
        let gmk2 = hogman_dag::Gmk::from_bytes([0x99; 32]);
        let dir = DirectorySnapshot {
            pen_name: "Wake Modes Pen".to_owned(),
            pen_slug: "wake-modes-pen".to_owned(),
            ..Default::default()
        };
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: other_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&gid, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(&gmk2, &gid, 1, 2, 2, &owner_sk.public_key(), &dir)
                    .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(revoke, None).unwrap();

        let report = reconcile_wakes_with_authority_atomic(&root, &gid, &state).unwrap();
        assert_eq!(report.purged_bot_bindings, 1);
        assert_eq!(
            report.revoked_published_wakers,
            vec![RevokedPublishedWaker {
                waker_device_pubkey_hex: other_sk.public_key().to_hex(),
                url_host: "hooks.bot.example".to_owned(),
                config_seq: 3,
            }]
        );
        // Read-only detector returns the exact same deduplicated entry without mutating disk.
        assert_eq!(
            detect_revoked_published_wakers_readonly(&root, &gid, &state).unwrap(),
            report.revoked_published_wakers
        );
        // Active bot_sk remains untouched.
        assert!(state.active_devices().contains_key(&bot_sk.public_key()));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pr4_store_helpers_monotonic_seq_prune_remove_all_and_secret_free_summary() {
        use hogman_dag::{
            AddDeviceOp, DirectorySnapshot, GeneratedRecoveryBundle, GenesisOp, LogOp,
            PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
            compute_key_commit, encrypt_directory, sign_device_pop,
            sign_genesis_freshness_attestation, wrap_gmk,
        };

        let root = temp_state_dir("pr4-helpers");
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let _store = seed_pen(&root, gid, PenLifecycleStatus::Active);
        let now = 1_760_000_000i64;

        let owner_dev = Ed25519SecretKey::generate().unwrap();
        let owner_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let waker_active = Ed25519SecretKey::generate().unwrap();
        let waker_active_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let waker_revoked = Ed25519SecretKey::generate().unwrap();
        let waker_revoked_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let gmk1 = hogman_dag::Gmk::from_bytes([0x41; 32]);
        let dir = DirectorySnapshot {
            pen_name: "PR4 Helpers Pen".to_owned(),
            pen_slug: "pr4-helpers".to_owned(),
            ..Default::default()
        };

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev, &gid, &owner_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &owner_ek,
                    &gid,
                    1,
                    1,
                    &owner_dev.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
                directory: encrypt_directory(&gmk1, &gid, 1, 1, 1, &owner_sk.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        for (sk, ek) in [
            (&waker_active, &waker_active_ek),
            (&waker_revoked, &waker_revoked_ek),
        ] {
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(sk, &gid, ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk1, ek, &gid, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(add, None).unwrap();
        }

        // 1. Backwards compatibility: PR 2/PR 3 JSON without `last_published_config_seq` parses cleanly.
        let legacy_json = serde_json::json!({
            "version": WAKES_FILE_VERSION,
            "bindings": {},
            "published_wakers": [{
                "waker_device_pubkey_hex": waker_revoked.public_key().to_hex(),
                "config_seq": 4,
                "url_host": "hooks.legacy.example",
                "published_at_unix": now - 10
            }]
        });
        atomic_write_private(
            &pen_wakes_file_path(&root, &gid),
            serde_json::to_string_pretty(&legacy_json).unwrap().as_bytes(),
        )
        .unwrap();
        let loaded_legacy = load_pen_wakes_readonly(&root, &gid).unwrap();
        assert_eq!(loaded_legacy.last_published_config_seq, 0);

        // `allocate_next_publish_config_seq_atomic` picks max(last_published_config_seq, max_waker_seq) + 1 = 5.
        assert_eq!(allocate_next_publish_config_seq_atomic(&root, &gid).unwrap(), 5);
        assert_eq!(allocate_next_publish_config_seq_atomic(&root, &gid).unwrap(), 6);

        // `record_published_waker_atomic` advances `last_published_config_seq` when recording higher seq.
        record_published_waker_atomic(
            &root,
            &gid,
            &waker_active.public_key(),
            8,
            "hooks.bot.example",
            now,
        )
        .unwrap();
        assert_eq!(
            load_pen_wakes_summary_readonly(&root, &gid)
                .unwrap()
                .last_published_config_seq,
            8
        );

        // 2. Revoke `waker_revoked` and prune it; active waker & last_published_config_seq stay intact.
        let gmk2 = hogman_dag::Gmk::from_bytes([0x42; 32]);
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: waker_revoked.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&gid, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(&gmk2, &gid, 1, 2, 2, &owner_sk.public_key(), &dir)
                    .unwrap(),
                additional_device_pubkeys: BTreeSet::new(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(revoke, None).unwrap();

        let pruned = prune_revoked_published_wakers_atomic(&root, &gid, &state).unwrap();
        assert_eq!(pruned.len(), 1);
        assert_eq!(
            pruned[0].waker_device_pubkey_hex,
            waker_revoked.public_key().to_hex()
        );
        let after_prune = load_pen_wakes_summary_readonly(&root, &gid).unwrap();
        assert_eq!(after_prune.published_wakers.len(), 1);
        assert_eq!(after_prune.last_published_config_seq, 8);

        // 3. Remove active waker from `published_wakers`, then add & remove a `LocalManual` binding:
        //    dual-role device MUST NOT wipe `wakes.json` because `last_published_config_seq == 8`!
        assert_eq!(
            remove_published_wakers_atomic(&root, &gid, &[waker_active.public_key()]).unwrap(),
            1
        );
        let manual_bot = Ed25519SecretKey::generate().unwrap().public_key();
        set_local_manual_wake_atomic(
            &root,
            &gid,
            &manual_bot,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url:
                        "https://hooks.summary.example/v1/canary-path-77?k=canary-q-78".to_owned(),
                    authorization: Some("Bearer wake-test-canary-token-79".to_owned()),
                    accept: Some("application/vnd.canary-accept+json".to_owned()),
                    static_body: br#"{"canary":"body-80"}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 50,
                expires_at_unix: Some(now + 3_600),
            },
            now,
        )
        .unwrap();

        // Secret-free summary projection MUST NOT contain any secret canary in Debug or JSON!
        let summary = load_pen_wakes_summary_readonly(&root, &gid).unwrap();
        let summary_dbg = format!("{summary:?}");
        let summary_json = serde_json::to_string(&summary).unwrap();
        for canary in [
            "canary-path-77",
            "canary-q-78",
            "wake-test-canary-token-79",
            "canary-accept",
            "body-80",
        ] {
            assert!(!summary_dbg.contains(canary), "Debug leaked {canary}");
            assert!(!summary_json.contains(canary), "JSON leaked {canary}");
        }
        let manual_sum = summary.bindings.get(&manual_bot.to_hex()).unwrap();
        assert!(!manual_sum.is_expired(now));
        assert!(manual_sum.is_expired(now + 3_600));
        assert_eq!(manual_sum.effective_daily_count(now), 0);

        assert!(remove_wake_binding_atomic(&root, &gid, &manual_bot, now).unwrap());
        assert!(
            pen_wakes_file_path(&root, &gid).exists(),
            "dual-role wakes.json must persist last_published_config_seq floor"
        );
        assert_eq!(
            allocate_next_publish_config_seq_atomic(&root, &gid).unwrap(),
            9
        );

        // 4. `remove_all_wake_bindings_atomic`: deletes LocalManual(seq==0), tombstones PeerPublished,
        //    preserves `last_published_config_seq` and `published_wakers`.
        let peer_bot = Ed25519SecretKey::generate().unwrap();
        let peer_cfg = make_signed_upsert(
            gid,
            &peer_bot,
            owner_dev.public_key(),
            3,
            "https://hooks.peer.example/v1/trigger",
            None,
            60,
            100,
            Some(now + 86_400),
        );
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *peer_bot.public_key().as_bytes(),
            [9u8; POBOX_ID_LEN],
            now,
            now,
            &peer_cfg,
        )
        .unwrap();
        set_local_manual_wake_atomic(
            &root,
            &gid,
            &manual_bot,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: "https://hooks.manual.example/v1/trigger".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 50,
                expires_at_unix: Some(now + 86_400),
            },
            now,
        )
        .unwrap();
        record_published_waker_atomic(
            &root,
            &gid,
            &waker_active.public_key(),
            9,
            "hooks.bot.example",
            now,
        )
        .unwrap();

        assert_eq!(remove_all_wake_bindings_atomic(&root, &gid, now).unwrap(), 2);
        let after_all = load_pen_wakes_readonly(&root, &gid).unwrap();
        assert!(!after_all.bindings.contains_key(&manual_bot.to_hex()));
        let tombstone = after_all.bindings.get(&peer_bot.public_key().to_hex()).unwrap();
        assert_eq!(tombstone.state, WakeBindingState::Cleared);
        assert!(tombstone.secrets.is_none());
        assert_eq!(tombstone.last_seen_config_seq, 3);
        assert_eq!(after_all.last_published_config_seq, 9);
        assert_eq!(after_all.published_wakers.len(), 1);

        // Fresh pen with only LocalManual(seq==0) wipes wakes.json cleanly on `remove_all`.
        let gid2 = GroupId([0x77; 32]);
        let _store2 = seed_pen(&root, gid2, PenLifecycleStatus::Active);
        set_local_manual_wake_atomic(
            &root,
            &gid2,
            &manual_bot,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: "https://hooks.wipe.example/v1/trigger".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 50,
                expires_at_unix: Some(now + 86_400),
            },
            now,
        )
        .unwrap();
        assert_eq!(remove_all_wake_bindings_atomic(&root, &gid2, now).unwrap(), 1);
        assert!(!pen_wakes_file_path(&root, &gid2).exists());

        let _ = fs::remove_dir_all(&root);
    }
}
