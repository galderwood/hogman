//! Signed Server-Sent Events (SSE) `/v2/pens/{group_id}/watch?since_seq={head_seq}`
//! listener with bounded line/event framing, clean cancellation, and exponential backoff.
//!
//! Whenever the registry pushes `event: log_entry`, `event: directory_updated`,
//! `event: host_shares`, or `event: resync`, this listener immediately wakes the per-pen
//! reconciliation loop via [`tokio::sync::Notify`].

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::header;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{Ed25519SecretKey, GroupId, derive_pen_transport_key};

use crate::ops;
use crate::registry_client::{
    HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, RegistryClient,
    RegistrySseEvent, canonical_request_auth_message, normalized_url_authority,
};
use crate::state::{
    ClientStore, PenLifecycleStatus, ValidatedAuthorityCache, open_hot_keychain,
    sweep_expired_door_keys, validate_control_plane_url,
};

use super::events::{DaemonEvent, DaemonEventBus};

/// Hard upper bound on any single SSE line or event payload read from `/watch` (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum time to wait for SSE `/watch` response headers before reconnecting (`CC-08`).
pub(super) const SSE_HEADER_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum idle interval without receiving any SSE chunk/keepalive before reconnecting (`CC-08`).
pub(super) const SSE_IDLE_CHUNK_TIMEOUT: Duration = Duration::from_secs(90);

/// Minimum anti-thundering-herd jitter delay before automatic post-GMK-rotation
/// `SignedHostShares` republish (`2 s`, `#6485` #3).
pub const AUTO_REPUBLISH_JITTER_MIN: Duration = Duration::from_secs(2);

/// Maximum anti-thundering-herd jitter delay before automatic post-GMK-rotation
/// `SignedHostShares` republish (`45 s`, `#6485` #3).
pub const AUTO_REPUBLISH_JITTER_MAX: Duration = Duration::from_secs(45);

/// Initial exponential backoff on transient network errors during automatic
/// `SignedHostShares` republish (`5 s`).
pub const AUTO_REPUBLISH_BACKOFF_INITIAL: Duration = Duration::from_secs(5);

/// Hard upper cap on exponential backoff during automatic `SignedHostShares` republish (`300 s`).
pub const AUTO_REPUBLISH_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Timing configuration for automatic post-GMK-rotation `SignedHostShares` republishing.
///
/// Production defaults spread re-PUTs across `2..=45 s` with `5 s -> 10 s -> ... -> 300 s`
/// bounded backoff on transient failures; tests may override to `Duration::ZERO` via
/// [`Self::zero_for_test`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoRepublishTiming {
    pub jitter_min: Duration,
    pub jitter_max: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
}

impl Default for AutoRepublishTiming {
    fn default() -> Self {
        Self {
            jitter_min: AUTO_REPUBLISH_JITTER_MIN,
            jitter_max: AUTO_REPUBLISH_JITTER_MAX,
            backoff_initial: AUTO_REPUBLISH_BACKOFF_INITIAL,
            backoff_max: AUTO_REPUBLISH_BACKOFF_MAX,
        }
    }
}

impl AutoRepublishTiming {
    /// Zero-jitter, fast-retry timing helper for deterministic tests.
    pub const fn zero_for_test() -> Self {
        Self {
            jitter_min: Duration::ZERO,
            jitter_max: Duration::ZERO,
            backoff_initial: Duration::from_millis(25),
            backoff_max: Duration::from_millis(200),
        }
    }

    pub(crate) fn sample_jitter(&self) -> Duration {
        use rand::RngExt;

        let min_ms = u64::try_from(self.jitter_min.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(self.jitter_max.as_millis()).unwrap_or(u64::MAX);
        if max_ms <= min_ms {
            return Duration::from_millis(min_ms);
        }
        let sampled_ms = rand::rng().random_range(min_ms..=max_ms);
        Duration::from_millis(sampled_ms)
    }
}

/// Per-pen daemon in-memory scheduler and `(gmk_epoch, content_hash)` idempotency tracker for
/// automatic post-GMK-rotation `SignedHostShares` republish (`#6481`, `#6485`).
#[derive(Debug, Clone)]
pub(crate) struct HostSharesAutoRepublishState {
    timing: AutoRepublishTiming,
    last_published: Option<(u64, [u8; 32])>,
    pending: Option<(u64, [u8; 32], tokio::time::Instant)>,
    backoff: Duration,
    backoff_epoch: Option<u64>,
}

impl HostSharesAutoRepublishState {
    pub(crate) fn new(timing: AutoRepublishTiming) -> Self {
        Self {
            timing,
            last_published: None,
            pending: None,
            backoff: Duration::ZERO,
            backoff_epoch: None,
        }
    }

    /// Immediately clears all pending republish timers and backoff state (called on revocation,
    /// host demotion, freeze, pending delete, pen removal, or empty local shares/streams).
    pub(crate) fn clear_pending_and_backoff(&mut self) {
        self.pending = None;
        self.backoff = Duration::ZERO;
        self.backoff_epoch = None;
    }

    /// Records that `(gmk_epoch, content_hash)` is already published and up to date, clearing
    /// any pending timer and resetting backoff.
    pub(crate) fn record_published(&mut self, gmk_epoch: u64, content_hash: [u8; 32]) {
        self.last_published = Some((gmk_epoch, content_hash));
        self.pending = None;
        self.backoff = Duration::ZERO;
        self.backoff_epoch = None;
    }

    /// Returns `true` iff `(gmk_epoch, content_hash)` was already published in memory.
    pub(crate) fn is_already_published(&self, gmk_epoch: u64, content_hash: [u8; 32]) -> bool {
        self.last_published == Some((gmk_epoch, content_hash))
    }

    /// Schedules a randomized jittered republish for `(gmk_epoch, content_hash)` unless already
    /// published or already scheduled for the identical tuple. Resets backoff cleanly when
    /// `gmk_epoch` advances. Returns `Some(delay)` if newly scheduled, `None` if skipped/kept.
    pub(crate) fn schedule_if_needed(
        &mut self,
        gmk_epoch: u64,
        content_hash: [u8; 32],
        now: tokio::time::Instant,
    ) -> Option<Duration> {
        if self.last_published == Some((gmk_epoch, content_hash)) {
            self.pending = None;
            return None;
        }
        if let Some((pend_ep, pend_hash, _)) = self.pending
            && pend_ep == gmk_epoch
            && pend_hash == content_hash
        {
            return None;
        }
        if self.backoff_epoch != Some(gmk_epoch) {
            self.backoff = Duration::ZERO;
            self.backoff_epoch = Some(gmk_epoch);
        }
        let jitter = self.timing.sample_jitter();
        self.pending = Some((gmk_epoch, content_hash, now + jitter));
        Some(jitter)
    }

    /// Records a transient network failure and schedules the next retry using bounded
    /// exponential backoff (`5 s -> 10 s -> 20 s -> ... -> 300 s` cap).
    pub(crate) fn record_transient_failure(
        &mut self,
        gmk_epoch: u64,
        content_hash: [u8; 32],
        now: tokio::time::Instant,
    ) -> Duration {
        let next_backoff = if self.backoff_epoch != Some(gmk_epoch) || self.backoff.is_zero() {
            self.timing.backoff_initial
        } else {
            self.backoff
                .saturating_mul(2)
                .min(self.timing.backoff_max)
        };
        self.backoff = next_backoff;
        self.backoff_epoch = Some(gmk_epoch);
        self.pending = Some((gmk_epoch, content_hash, now + next_backoff));
        next_backoff
    }

    /// Returns the next scheduled republish deadline, if any.
    pub(crate) fn next_deadline(&self) -> Option<tokio::time::Instant> {
        self.pending.map(|(_, _, at)| at)
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Parsed SSE frame emitted by [`SseLineParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Bounded streaming SSE parser enforcing a hard `max_bytes` line/payload limit.
#[derive(Debug, Clone)]
pub struct SseLineParser {
    line_buf: Vec<u8>,
    event: Option<String>,
    data: String,
    max_bytes: usize,
}

impl Default for SseLineParser {
    fn default() -> Self {
        Self::new(MAX_SSE_FRAME_BYTES)
    }
}

impl SseLineParser {
    /// Creates a new bounded SSE parser.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event: None,
            data: String::new(),
            max_bytes: max_bytes.max(128),
        }
    }

    /// Feeds incoming bytes and returns all complete [`SseEvent`]s separated by blank lines.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, String> {
        let mut out = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if let Some(ev) = self.process_line()? {
                    out.push(ev);
                }
            } else {
                if self.line_buf.len() >= self.max_bytes {
                    return Err(format!(
                        "SSE line exceeded maximum {} byte limit",
                        self.max_bytes
                    ));
                }
                self.line_buf.push(b);
            }
        }
        Ok(out)
    }

    /// Flushes any trailing line/event on clean EOF.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>, String> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty()
            && let Some(ev) = self.process_line()?
        {
            out.push(ev);
        }
        if let Some(ev) = self.flush_event() {
            out.push(ev);
        }
        Ok(out)
    }

    fn process_line(&mut self) -> Result<Option<SseEvent>, String> {
        if self.line_buf.last() == Some(&b'\r') {
            self.line_buf.pop();
        }
        let line = match std::str::from_utf8(&self.line_buf) {
            Ok(s) => s,
            Err(err) => {
                self.line_buf.clear();
                return Err(format!("invalid UTF-8 in SSE line: {err}"));
            }
        };
        let dispatched = if line.is_empty() {
            self.flush_event()
        } else if line.starts_with(':') {
            None
        } else if let Some(ev_name) = line.strip_prefix("event:") {
            self.event = Some(ev_name.trim().to_owned());
            None
        } else if let Some(raw_data) = line.strip_prefix("data:") {
            let piece = raw_data.strip_prefix(' ').unwrap_or(raw_data);
            let extra = if self.data.is_empty() {
                piece.len()
            } else {
                piece.len().saturating_add(1)
            };
            if self.data.len().saturating_add(extra) > self.max_bytes {
                self.line_buf.clear();
                return Err(format!(
                    "SSE data payload exceeded maximum {} byte limit",
                    self.max_bytes
                ));
            }
            if !self.data.is_empty() {
                self.data.push('\n');
            }
            self.data.push_str(piece);
            None
        } else {
            None
        };
        self.line_buf.clear();
        Ok(dispatched)
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.event.is_none() && self.data.is_empty() {
            return None;
        }
        Some(SseEvent {
            event: self.event.take(),
            data: std::mem::take(&mut self.data),
        })
    }
}

/// Configuration for one pen's signed SSE `/watch` listener task.
#[derive(Debug)]
pub struct PenSseWatchParams {
    pub group_id: GroupId,
    pub registry_url: Url,
    pub proxy: Option<Url>,
    pub sk_transport: Ed25519SecretKey,
    pub head_seq: Arc<AtomicU64>,
    pub sync_notify: Arc<Notify>,
    pub allow_insecure_http: bool,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub cancel: CancellationToken,
}

/// Validates a registry base URL for SSE watch, enforcing the control-plane scheme/host
/// policy and rejecting any query string or fragment (matching `RegistryClient::new`).
pub(super) fn validate_sse_registry_url(
    registry_url: &Url,
    allow_insecure_http: bool,
) -> Result<(), String> {
    validate_control_plane_url("registry", registry_url, allow_insecure_http)
        .map_err(|err| err.to_string())?;
    if registry_url.query().is_some() || registry_url.fragment().is_some() {
        return Err("registry base URL must not include query string or fragment".to_owned());
    }
    Ok(())
}

const POBOX_WAKE_DIRECT: u8 = 0b01;
const POBOX_WAKE_SHOUT: u8 = 0b10;

/// PO Box lane wakeup classified from a signed SSE frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoboxWake {
    Direct,
    Shout,
    Both,
}

impl PoboxWake {
    const fn bits(self) -> u8 {
        match self {
            Self::Direct => POBOX_WAKE_DIRECT,
            Self::Shout => POBOX_WAKE_SHOUT,
            Self::Both => POBOX_WAKE_DIRECT | POBOX_WAKE_SHOUT,
        }
    }
}

/// Parses `pobox_direct`, `pobox_shout`, and `pobox_resync` SSE events and verifies
/// `event.group_id == expected_group_id`. Returns `None` for non-messaging or mismatched events.
pub(super) fn classify_pobox_wake(ev: &SseEvent, expected_group_id: &GroupId) -> Option<PoboxWake> {
    let parsed = match RegistrySseEvent::parse(ev.event.as_deref(), &ev.data) {
        Ok(Some(p)) => p,
        Ok(None) => return None,
        Err(err) => {
            warn!(%err, "ignoring malformed PO Box SSE wake event");
            return None;
        }
    };
    if parsed.group_id() != *expected_group_id {
        warn!(
            expected = %expected_group_id.to_hex(),
            actual = %parsed.group_id().to_hex(),
            "ignoring PO Box SSE wake event with mismatched group_id"
        );
        return None;
    }
    match parsed {
        RegistrySseEvent::PoboxDirect { .. } => Some(PoboxWake::Direct),
        RegistrySseEvent::PoboxShout { .. } => Some(PoboxWake::Shout),
        RegistrySseEvent::PoboxResync { .. } => Some(PoboxWake::Both),
        RegistrySseEvent::PoboxDoorDrop { .. } | RegistrySseEvent::PoboxOwner { .. } => None,
    }
}

/// Best-effort startup sweep deleting expired ephemeral `DoorHybridKem` keychain slots.
/// Never panics or crashes the daemon on error.
pub(super) fn sweep_expired_door_keys_on_startup(state_dir: &std::path::Path, now_unix: i64) {
    let store = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            warn!(%err, "daemon startup door-key sweep: failed opening ClientStore");
            return;
        }
    };
    let keychain = match open_hot_keychain(state_dir) {
        Ok(kc) => kc,
        Err(err) => {
            warn!(%err, "daemon startup door-key sweep: failed opening hot keychain");
            return;
        }
    };
    match sweep_expired_door_keys(&store, &keychain, now_unix) {
        Ok(0) => {}
        Ok(swept) => debug!(swept, "daemon startup swept expired PO Box door keys"),
        Err(err) => warn!(%err, "daemon startup door-key sweep failed"),
    }
}

/// Best-effort idempotent startup sweep deleting residual `pen_gmk` keychain slots for every
/// pen whose persisted status is not [`PenLifecycleStatus::Active`] (`Frozen`, `Quarantined`,
/// or `PendingDelete`). Never panics or crashes the daemon on error.
pub(super) fn sweep_non_active_pen_gmks_on_startup(state_dir: &std::path::Path) {
    let store = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            warn!(%err, "daemon startup non-Active GMK sweep: failed opening ClientStore");
            return;
        }
    };
    let keychain = match open_hot_keychain(state_dir) {
        Ok(kc) => kc,
        Err(err) => {
            warn!(%err, "daemon startup non-Active GMK sweep: failed opening hot keychain");
            return;
        }
    };
    match store.sweep_non_active_pen_gmks(&keychain) {
        Ok(0) => {}
        Ok(swept) => debug!(swept, "daemon startup swept non-Active pen GMK slots"),
        Err(err) => warn!(%err, "daemon startup non-Active GMK sweep failed"),
    }
}

/// Best-effort idempotent startup sweep zero-wiping any leftover retired
/// `<state_dir>/pens/<gid>/wakes.json` files left on disk by pre-Wave-4C-1 versions (`#6610`).
/// Never panics or crashes the daemon on error; logs warnings if a leftover entry is refused
/// (e.g., symlink, reparse point, or non-owner-owned).
pub(super) fn sweep_retired_wakes_files_on_startup(state_dir: &std::path::Path) {
    let mut wiped = 0usize;
    let mut seen = std::collections::HashSet::new();
    if let Ok(store) = ClientStore::open_readonly(state_dir.to_path_buf()) {
        for pen in store.list_pens() {
            seen.insert(pen.group_id.to_hex());
            match crate::state::cleanup_retired_wakes_file(state_dir, &pen.group_id) {
                Ok(true) => wiped += 1,
                Ok(false) => {}
                Err(err) => warn!(
                    group_id = %pen.group_id.to_hex(),
                    %err,
                    "daemon startup retired wakes.json cleanup refused/failed"
                ),
            }
        }
    }

    let pens_dir = state_dir.join("pens");
    let pens_meta = match std::fs::symlink_metadata(&pens_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if wiped > 0 {
                debug!(wiped, "daemon startup zero-wiped retired wakes.json files");
            }
            return;
        }
        Err(err) => {
            warn!(%err, "daemon startup retired wakes.json sweep failed inspecting pens dir");
            return;
        }
    };
    #[cfg(windows)]
    let pens_is_reparse = {
        use std::os::windows::fs::MetadataExt;
        (pens_meta.file_attributes() & 0x0400) != 0
    };
    #[cfg(not(windows))]
    let pens_is_reparse = false;
    if pens_meta.file_type().is_symlink() || pens_is_reparse || !pens_meta.file_type().is_dir() {
        warn!(
            path = %pens_dir.display(),
            "daemon startup retired wakes.json sweep refused symlink or non-directory pens dir"
        );
        return;
    }

    if let Ok(entries) = std::fs::read_dir(&pens_dir) {
        for entry in entries.flatten().take(1024) {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if seen.contains(name_str) {
                continue;
            }
            let pen_dir = entry.path();
            match crate::state::cleanup_retired_wakes_file_in_pen_dir(&pen_dir) {
                Ok(true) => wiped += 1,
                Ok(false) => {}
                Err(err) => warn!(
                    path = %pen_dir.display(),
                    %err,
                    "daemon startup retired wakes.json cleanup refused/failed"
                ),
            }
        }
    }
    if wiped > 0 {
        debug!(wiped, "daemon startup zero-wiped retired wakes.json files");
    }
}

fn sweep_retired_pobox_subdir_on_startup(
    state_dir: &std::path::Path,
    subdir_label: &str,
    cleanup_by_pen: fn(&std::path::Path, &GroupId) -> hogman_client_core::Result<bool>,
    cleanup_in_pobox_dir: fn(&std::path::Path) -> hogman_client_core::Result<bool>,
) {
    let mut wiped = 0usize;
    let mut seen = std::collections::HashSet::new();
    if let Ok(store) = ClientStore::open_readonly(state_dir.to_path_buf()) {
        for pen in store.list_pens() {
            seen.insert(pen.group_id.to_hex());
            match cleanup_by_pen(state_dir, &pen.group_id) {
                Ok(true) => wiped += 1,
                Ok(false) => {}
                Err(err) => warn!(
                    group_id = %pen.group_id.to_hex(),
                    subdir = subdir_label,
                    %err,
                    "daemon startup retired PO Box subdir cleanup refused/failed"
                ),
            }
        }
    }

    let pobox_dir = state_dir.join("pobox");
    let pobox_meta = match std::fs::symlink_metadata(&pobox_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if wiped > 0 {
                debug!(
                    removed_dirs = wiped,
                    subdir = subdir_label,
                    "daemon startup cleaned up retired PO Box directories"
                );
            }
            return;
        }
        Err(err) => {
            warn!(
                subdir = subdir_label,
                %err,
                "daemon startup retired PO Box subdir sweep failed inspecting pobox dir"
            );
            return;
        }
    };
    if crate::state::is_symlink_or_reparse_point(&pobox_meta) || !pobox_meta.file_type().is_dir() {
        warn!(
            path = %pobox_dir.display(),
            subdir = subdir_label,
            "daemon startup retired PO Box subdir sweep refused symlink or non-directory pobox dir"
        );
        return;
    }

    if let Ok(entries) = std::fs::read_dir(&pobox_dir) {
        for entry in entries.flatten().take(1024) {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if seen.contains(name_str) {
                continue;
            }
            let pobox_pen_dir = entry.path();
            match cleanup_in_pobox_dir(&pobox_pen_dir) {
                Ok(true) => wiped += 1,
                Ok(false) => {}
                Err(err) => warn!(
                    path = %pobox_pen_dir.display(),
                    subdir = subdir_label,
                    %err,
                    "daemon startup retired PO Box subdir cleanup refused/failed"
                ),
            }
        }
    }
    if wiped > 0 {
        debug!(
            removed_dirs = wiped,
            subdir = subdir_label,
            "daemon startup cleaned up retired PO Box directories"
        );
    }
}

/// Best-effort idempotent startup sweep zero-wiping any leftover retired
/// `<state_dir>/pobox/<gid>/sealed_secrets/` directories left on disk by pre-Wave-4C-2
/// versions (`#6610`). Never panics or crashes the daemon on error; logs warnings if a leftover
/// entry is refused (e.g., symlink, reparse point, or non-owner-owned).
pub(super) fn sweep_retired_sealed_secrets_on_startup(state_dir: &std::path::Path) {
    sweep_retired_pobox_subdir_on_startup(
        state_dir,
        "sealed_secrets/",
        crate::state::cleanup_retired_sealed_secrets_dir,
        crate::state::cleanup_retired_sealed_secrets_dir_in_pobox_dir,
    );
}

/// Best-effort idempotent startup sweep zero-wiping any leftover retired
/// `<state_dir>/pobox/<gid>/agent_results/` directories left on disk by `v0.2.14` versions.
/// Never panics or crashes the daemon on error; logs warnings if a leftover entry is refused
/// (e.g., symlink, reparse point, or non-owner-owned).
pub(super) fn sweep_retired_agent_results_on_startup(state_dir: &std::path::Path) {
    sweep_retired_pobox_subdir_on_startup(
        state_dir,
        "agent_results/",
        crate::state::cleanup_retired_agent_results_dir,
        crate::state::cleanup_retired_agent_results_dir_in_pobox_dir,
    );
}

/// Best-effort idempotent startup sweep migrating any legacy `v0.2.14`
/// `<state_dir>/pobox/<gid>/{inbox.json,sent_dms.json}` files for active pens into the unified
/// `envelopes/` + `sent_envelopes.json` stores and zero-wiping the legacy files after atomic
/// commit. Migrates whichever legacy file is valid while logging path-scoped warnings for any
/// corrupt/refused file without aborting daemon boot.
pub(super) fn migrate_legacy_pobox_files_on_startup(state_dir: &std::path::Path, now_unix: i64) {
    let Ok(store) = ClientStore::open_readonly(state_dir.to_path_buf()) else {
        return;
    };
    for pen in store.list_pens() {
        if !matches!(pen.status, PenLifecycleStatus::Active) {
            continue;
        }
        let env_store = crate::state::PoboxEnvelopeStore::new(state_dir, pen.group_id);
        let (_outcome, warnings) = env_store.migrate_legacy_v1_files_best_effort(now_unix);
        for warning in warnings {
            warn!(
                group_id = %pen.group_id.to_hex(),
                warning = %warning,
                "daemon startup legacy PO Box v1 migration warning; leaving corrupt legacy file untouched"
            );
        }
    }
}

/// Coalescing signal handle triggering a pen's background PO Box sync worker (`DX-07`/`RT-04`).
#[derive(Debug, Clone)]
pub(super) struct PoboxWakeSignal {
    bits: Arc<AtomicU8>,
    notify: Arc<Notify>,
}

impl PoboxWakeSignal {
    pub(super) fn new() -> Self {
        Self {
            bits: Arc::new(AtomicU8::new(0)),
            notify: Arc::new(Notify::new()),
        }
    }

    pub(super) fn wake(&self, wake: PoboxWake) {
        self.bits.fetch_or(wake.bits(), Ordering::Release);
        self.notify.notify_one();
    }
}

/// Best-effort handler for coalesced PO Box SSE/startup/reconcile wakeups (`pobox_direct`,
/// `pobox_shout`, `pobox_resync`). Runs independently of Layer-0 sync and never stalls it.
///
/// Emits metadata-only [`DaemonEvent::PoboxDirectReceived`] and [`DaemonEvent::ShoutReceived`]
/// events onto `event_bus` for every newly committed message/shout.
#[cfg(test)]
pub(super) async fn handle_pobox_wake(
    state_dir: &std::path::Path,
    group_id: &GroupId,
    registry_url: &Url,
    allow_insecure_http: bool,
    wake: PoboxWake,
) {
    handle_pobox_wake_with_bus(
        state_dir,
        group_id,
        registry_url,
        allow_insecure_http,
        wake,
        None,
        None,
    )
    .await;
}

/// Drains local PO Box lanes for `group_id` on an explicit wakeup and publishes
/// metadata-only [`DaemonEvent`]s onto `event_bus`.
pub async fn handle_pobox_wake_with_bus(
    state_dir: &std::path::Path,
    group_id: &GroupId,
    registry_url: &Url,
    allow_insecure_http: bool,
    wake: PoboxWake,
    event_bus: Option<&DaemonEventBus>,
    authority_cache: Option<&Arc<ValidatedAuthorityCache>>,
) {
    let sd = state_dir.to_path_buf();
    let gid = *group_id;
    let reg_url = registry_url.clone();
    let cache_opt = authority_cache.cloned();
    let init_res = tokio::task::spawn_blocking(move || {
        let store = match ClientStore::open(sd.clone()) {
            Ok(s) => s,
            Err(err) => {
                warn!(group_id = %gid.to_hex(), %err, "PO Box wake failed opening ClientStore");
                return None;
            }
        };
        let rec = store.get_pen(&gid)?;
        if !matches!(rec.status, PenLifecycleStatus::Active) {
            return None;
        }
        let pen_slug = rec.pen_slug.clone();
        let keychain = match open_hot_keychain(&sd) {
            Ok(kc) => kc,
            Err(err) => {
                warn!(group_id = %gid.to_hex(), %err, "PO Box wake failed opening hot keychain");
                return None;
            }
        };
        let local_state = match cache_opt {
            Some(ref cache) => match cache.get_or_load_readonly(&store, rec) {
                Ok(Some(st)) => (*st).clone(),
                Ok(None) => return None,
                Err(err) => {
                    warn!(group_id = %gid.to_hex(), %err, "PO Box wake failed loading authority log");
                    return None;
                }
            },
            None => match store.load_pen_authority_log_readonly(&gid) {
                Ok(Some(st)) => st,
                Ok(None) => return None,
                Err(err) => {
                    warn!(group_id = %gid.to_hex(), %err, "PO Box wake failed loading authority log");
                    return None;
                }
            },
        };
        if local_state.is_frozen() || local_state.is_pending_delete() {
            return None;
        }
        let master_seed = match ops::load_master_seed_readonly(&keychain) {
            Ok(s) => s,
            Err(err) => {
                warn!(group_id = %gid.to_hex(), %err, "PO Box wake missing master seed");
                return None;
            }
        };
        let client = match RegistryClient::for_state_dir(
            store.root_dir(),
            reg_url,
            allow_insecure_http,
        ) {
            Ok(c) => c,
            Err(err) => {
                warn!(group_id = %gid.to_hex(), %err, "PO Box wake failed constructing RegistryClient");
                return None;
            }
        };
        Some((store, keychain, master_seed, client, pen_slug, local_state))
    })
    .await;
    let Some((mut store, keychain, master_seed, client, pen_slug, local_state)) =
        init_res.ok().flatten()
    else {
        return;
    };
    let group_id_hex = group_id.to_hex();
    let sk_device = derive_pen_transport_key(&master_seed, group_id);
    // Sync Layer-0 authority state before reading direct mail or shouts (fail closed on error),
    // reusing the already-loaded/cached verified local AuthorityState for incremental sync.
    let (mut state, _meta) = match ops::sync_authority_state_from_registry_with_local(
        &mut store,
        &client,
        &sk_device,
        group_id,
        Some(local_state),
    )
    .await
    {
        Ok(synced) => synced,
        Err(err) => {
            warn!(group_id = %group_id_hex, %err, "PO Box wake failed syncing Layer-0 state; failing closed");
            return;
        }
    };
    if state.is_frozen()
        || state.is_pending_delete()
        || state.revoked_pubkeys().contains(&sk_device.public_key())
    {
        return;
    }

    let now_unix = ops::unix_now_secs();
    let bits = wake.bits();

    if (bits & POBOX_WAKE_DIRECT) != 0 {
        let sd = state_dir.to_path_buf();
        let gid = *group_id;
        let kem_res = tokio::task::spawn_blocking(move || {
            let kc = open_hot_keychain(&sd)?;
            ops::load_device_hybrid_kem(&kc, gid)
        })
        .await;
        match kem_res {
            Ok(Ok(device_kp)) => {
                match ops::pobox::sync_direct_inbox(
                    &client, &store, &state, &sk_device, &device_kp, now_unix,
                )
                .await
                {
                    Ok(out) => {
                        if let Some(bus) = event_bus {
                            for item in out.committed {
                                bus.publish(DaemonEvent::PoboxDirectReceived {
                                    pen: pen_slug.clone(),
                                    group_id: group_id_hex.clone(),
                                    app: item.app,
                                    msg_id: item.msg_id_hex,
                                    sender_peer_id: item.sender_peer_id,
                                    received_at_unix: item.received_at_unix,
                                });
                            }
                        }
                    }
                    Err(err) => {
                        warn!(group_id = %group_id_hex, %err, "PO Box direct inbox sync failed");
                    }
                }
            }
            Ok(Err(err)) => {
                warn!(group_id = %group_id_hex, %err, "PO Box wake missing device hybrid KEM");
            }
            Err(err) => {
                warn!(group_id = %group_id_hex, %err, "PO Box wake KEM load task panicked");
            }
        }
    }

    if (bits & POBOX_WAKE_SHOUT) != 0 {
        let emit_shouts = |bus_opt: Option<&DaemonEventBus>,
                           committed: Vec<ops::pobox::CommittedShoutMessage>| {
            if let Some(bus) = bus_opt {
                for item in committed {
                    bus.publish(DaemonEvent::ShoutReceived {
                        pen: pen_slug.clone(),
                        group_id: group_id_hex.clone(),
                        app: item.app,
                        msg_id: item.msg_id_hex,
                        sender_peer_id: item.sender_peer_id,
                        received_at_unix: item.received_at_unix,
                    });
                }
            }
        };
        match ops::load_or_unwrap_verified_pen_gmk(
            &mut store, &keychain, &client, &sk_device, &state,
        )
        .await
        {
            Ok(gmk) => {
                match ops::pobox::sync_shouts(&client, &store, &state, &gmk, &sk_device, now_unix)
                    .await
                {
                    Ok(out) if out.needs_layer0_resync => {
                        emit_shouts(event_bus, out.committed);
                        match ops::sync_authority_state_from_registry_with_local(
                            &mut store,
                            &client,
                            &sk_device,
                            group_id,
                            Some(state),
                        )
                        .await
                        {
                            Ok((resynced_state, _meta)) => {
                                state = resynced_state;
                                match ops::load_or_unwrap_verified_pen_gmk(
                                    &mut store, &keychain, &client, &sk_device, &state,
                                )
                                .await
                                {
                                    Ok(new_gmk) => {
                                        match ops::pobox::sync_shouts_with_options(
                                            &client,
                                            &store,
                                            &state,
                                            &new_gmk,
                                            &sk_device,
                                            now_unix,
                                            &out.future_epoch_seqs,
                                        )
                                        .await
                                        {
                                            Ok(retry_out) => {
                                                emit_shouts(event_bus, retry_out.committed);
                                            }
                                            Err(err) => {
                                                warn!(group_id = %group_id_hex, %err, "PO Box shout retry sync failed after Layer-0 resync");
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        warn!(group_id = %group_id_hex, %err, "PO Box wake failed reloading/unwrapping verified GMK after Layer-0 resync");
                                    }
                                }
                            }
                            Err(err) => {
                                warn!(group_id = %group_id_hex, %err, "PO Box wake Layer-0 resync failed for future-epoch shout");
                            }
                        }
                    }
                    Ok(out) => {
                        emit_shouts(event_bus, out.committed);
                    }
                    Err(err) => {
                        warn!(group_id = %group_id_hex, %err, "PO Box shout sync failed");
                    }
                }
            }
            Err(err) => {
                warn!(group_id = %group_id_hex, %err, "PO Box wake missing/unwrappable verified GMK");
            }
        }
    }
}

/// Spawns one coalescing background PO Box sync worker per active pen and immediately schedules
/// an initial `PoboxWake::Both` startup drain (`DX-07`/`RT-04`) so messages queued while the
/// device was asleep/offline are delivered automatically on daemon startup.
pub(super) fn spawn_pobox_wake_worker_for_pen(
    state_dir: PathBuf,
    group_id: GroupId,
    registry_url: Url,
    allow_insecure_http: bool,
    event_bus: Option<DaemonEventBus>,
    authority_cache: Option<Arc<ValidatedAuthorityCache>>,
    cancel: CancellationToken,
) -> (PoboxWakeSignal, JoinHandle<()>) {
    let signal = PoboxWakeSignal::new();
    // Trigger #1 (`DX-07`/`RT-04`): drain queued direct + shout mail on pen startup.
    signal.wake(PoboxWake::Both);
    let handle = spawn_pobox_wake_worker(
        state_dir,
        group_id,
        registry_url,
        allow_insecure_http,
        Arc::clone(&signal.bits),
        Arc::clone(&signal.notify),
        event_bus,
        authority_cache,
        cancel,
    );
    (signal, handle)
}

#[allow(clippy::too_many_arguments)]
fn spawn_pobox_wake_worker(
    state_dir: PathBuf,
    group_id: GroupId,
    registry_url: Url,
    allow_insecure_http: bool,
    pending_bits: Arc<AtomicU8>,
    notify: Arc<Notify>,
    event_bus: Option<DaemonEventBus>,
    authority_cache: Option<Arc<ValidatedAuthorityCache>>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            loop {
                if cancel.is_cancelled() {
                    return;
                }
                let bits = pending_bits.swap(0, Ordering::AcqRel);
                if bits == 0 {
                    break;
                }
                let wake = match (
                    (bits & POBOX_WAKE_DIRECT) != 0,
                    (bits & POBOX_WAKE_SHOUT) != 0,
                ) {
                    (true, true) => PoboxWake::Both,
                    (true, false) => PoboxWake::Direct,
                    (false, true) => PoboxWake::Shout,
                    (false, false) => continue,
                };
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = handle_pobox_wake_with_bus(
                        &state_dir,
                        &group_id,
                        &registry_url,
                        allow_insecure_http,
                        wake,
                        event_bus.as_ref(),
                        authority_cache.as_ref(),
                    ) => {}
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = notify.notified() => {}
            }
        }
    })
}

/// RAII health-state tracker updating a pen's `sse_healthy` flag and waking the per-pen
/// reconcile loop strictly when the stream transitions between healthy and unhealthy (`RUN-035`).
struct SseHealthTracker(Option<(Arc<AtomicBool>, Arc<Notify>)>);

impl SseHealthTracker {
    fn set(&self, healthy: bool) {
        if let Some((ref flag, ref notify)) = self.0 {
            let prev = flag.swap(healthy, Ordering::AcqRel);
            if prev != healthy {
                notify.notify_one();
            }
        }
    }
}

impl Drop for SseHealthTracker {
    fn drop(&mut self) {
        self.set(false);
    }
}

/// Spawns a signed SSE `/v2/pens/{group_id}/watch?since_seq={head_seq}` background listener
/// that wakes `sync_notify` whenever `log_entry`, `directory_updated`, `host_shares`, or `resync` arrives.
pub fn spawn_pen_sse_watcher(params: PenSseWatchParams) -> JoinHandle<()> {
    spawn_pen_sse_watcher_inner(params, None, None, None)
}

/// Variant of [`spawn_pen_sse_watcher`] that sweeps expired door keys on startup, drains PO Box
/// on every SSE `/watch` (re)connect (`DX-07`/`RT-04`), dispatches coalesced `pobox_direct`,
/// `pobox_shout`, and `pobox_resync` wakeups through `pobox_signal`, and tracks live SSE
/// stream health via `(sse_healthy, sse_state_notify)` for idle fallback backoff (`RUN-035`).
pub(super) fn spawn_pen_sse_watcher_with_pobox(
    params: PenSseWatchParams,
    state_dir: PathBuf,
    pobox_signal: PoboxWakeSignal,
    sse_healthy: Arc<AtomicBool>,
    sse_state_notify: Arc<Notify>,
) -> JoinHandle<()> {
    spawn_pen_sse_watcher_inner(
        params,
        Some(state_dir),
        Some(pobox_signal),
        Some((sse_healthy, sse_state_notify)),
    )
}

#[cfg(test)]
pub(super) fn spawn_pen_sse_watcher_with_health(
    params: PenSseWatchParams,
    sse_healthy: Arc<AtomicBool>,
    sse_state_notify: Arc<Notify>,
) -> JoinHandle<()> {
    spawn_pen_sse_watcher_inner(params, None, None, Some((sse_healthy, sse_state_notify)))
}

fn spawn_pen_sse_watcher_inner(
    params: PenSseWatchParams,
    pobox_state_dir: Option<PathBuf>,
    external_pobox_signal: Option<PoboxWakeSignal>,
    sse_health: Option<(Arc<AtomicBool>, Arc<Notify>)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let health = SseHealthTracker(sse_health);
        health.set(false);
        if let Some(ref state_dir) = pobox_state_dir {
            let sd = state_dir.clone();
            let now_unix = ops::unix_now_secs();
            let _ = tokio::task::spawn_blocking(move || {
                sweep_expired_door_keys_on_startup(&sd, now_unix);
            })
            .await;
        }

        if let Err(err) =
            validate_sse_registry_url(&params.registry_url, params.allow_insecure_http)
        {
            warn!(%err, "refusing to start daemon SSE watch with invalid registry URL");
            return;
        }
        let authority = match normalized_url_authority(&params.registry_url) {
            Ok(a) => a,
            Err(err) => {
                warn!(%err, "daemon SSE watch missing registry URL authority");
                return;
            }
        };
        let builder = reqwest::Client::builder()
            .https_only(!params.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10));
        let builder = match crate::config::apply_proxy_for_upstream(
            builder,
            &params.registry_url,
            params.proxy.as_ref(),
        ) {
            Ok(b) => b,
            Err(err) => {
                warn!(%err, "failed configuring proxy for daemon SSE watch");
                return;
            }
        };
        let http = match builder.build() {
            Ok(c) => c,
            Err(err) => {
                warn!(%err, "failed creating HTTP client for daemon SSE watch");
                return;
            }
        };

        let (pobox_signal, _owned_pobox_worker) = match external_pobox_signal {
            Some(sig) => (Some(sig), None),
            None => match pobox_state_dir.as_ref() {
                Some(state_dir) => {
                    let (sig, worker) = spawn_pobox_wake_worker_for_pen(
                        state_dir.clone(),
                        params.group_id,
                        params.registry_url.clone(),
                        params.allow_insecure_http,
                        None,
                        None,
                        params.cancel.clone(),
                    );
                    (Some(sig), Some(AbortOnDrop(worker)))
                }
                None => (None, None),
            },
        };

        let dispatch_event = |ev: &SseEvent| {
            if should_wake_sync(ev) {
                params.sync_notify.notify_one();
            } else if let Some(wake) = classify_pobox_wake(ev, &params.group_id) {
                if let Some(ref sig) = pobox_signal {
                    sig.wake(wake);
                } else {
                    debug!(
                        group_id = %params.group_id.to_hex(),
                        ?wake,
                        "received PO Box SSE wake without state_dir configured"
                    );
                }
            }
        };

        let base_prefix = params.registry_url.path().trim_end_matches('/').to_owned();
        let base_trimmed = params
            .registry_url
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let group_hex = params.group_id.to_hex();
        let min_backoff = params.initial_backoff.max(Duration::from_millis(100));
        let max_backoff = params.max_backoff.max(min_backoff);
        let mut backoff = min_backoff;

        loop {
            if params.cancel.is_cancelled() {
                break;
            }

            let since_seq = params.head_seq.load(Ordering::Acquire);
            let rel_path_and_query = format!("/v2/pens/{group_hex}/watch?since_seq={since_seq}");
            let full_path_and_query = format!("{base_prefix}{rel_path_and_query}");
            let url = format!("{base_trimmed}{rel_path_and_query}");

            let req = match build_signed_sse_request(
                &http,
                &url,
                &authority,
                &full_path_and_query,
                &params.sk_transport,
            ) {
                Ok(r) => r,
                Err(err) => {
                    warn!(%err, "failed signing daemon SSE watch request");
                    break;
                }
            };

            let resp = tokio::select! {
                biased;
                _ = params.cancel.cancelled() => break,
                res = tokio::time::timeout(SSE_HEADER_TIMEOUT, req.send()) => res,
            };

            match resp {
                Ok(Ok(mut r)) if r.status().is_success() => {
                    if let Err(err) =
                        crate::dev_guard::reject_prod_http_response_headers_in_dev_client(
                            "registry-sse",
                            r.headers(),
                        )
                    {
                        warn!(%err, group_id = %group_hex, "refusing daemon SSE watch due to prod server identity");
                        return;
                    }
                    backoff = min_backoff;
                    health.set(true);
                    // Trigger #2 (`DX-07`/`RT-04`): drain queued PO Box direct + shout mail on
                    // every SSE `/watch` (re)connect so mail queued while offline is delivered!
                    if let Some(ref sig) = pobox_signal {
                        sig.wake(PoboxWake::Both);
                    }
                    let mut parser = SseLineParser::new(MAX_SSE_FRAME_BYTES);
                    loop {
                        let next_chunk = tokio::select! {
                            biased;
                            _ = params.cancel.cancelled() => return,
                            chunk = tokio::time::timeout(SSE_IDLE_CHUNK_TIMEOUT, r.chunk()) => chunk,
                        };
                        match next_chunk {
                            Ok(Ok(Some(bytes))) => match parser.push_bytes(&bytes) {
                                Ok(events) => {
                                    for ev in events {
                                        dispatch_event(&ev);
                                    }
                                }
                                Err(err) => {
                                    warn!(%err, group_id = %group_hex, "daemon SSE frame failed validation; reconnecting");
                                    break;
                                }
                            },
                            Ok(Ok(None)) => {
                                if let Ok(events) = parser.finish() {
                                    for ev in events {
                                        dispatch_event(&ev);
                                    }
                                }
                                // Clean EOF (e.g. server restart or auth change): nudge sync once.
                                params.sync_notify.notify_one();
                                break;
                            }
                            Ok(Err(err)) => {
                                debug!(%err, group_id = %group_hex, "daemon SSE read error; reconnecting");
                                break;
                            }
                            Err(_) => {
                                debug!(
                                    group_id = %group_hex,
                                    idle_secs = SSE_IDLE_CHUNK_TIMEOUT.as_secs(),
                                    "daemon SSE watch idle chunk timeout; reconnecting"
                                );
                                break;
                            }
                        }
                    }
                    health.set(false);
                }
                Ok(Ok(r)) => {
                    health.set(false);
                    let status = r.status();
                    debug!(%status, group_id = %group_hex, "daemon SSE watch returned non-2xx; backing off");
                    if status == http::StatusCode::FORBIDDEN {
                        params.sync_notify.notify_one();
                    }
                }
                Ok(Err(err)) => {
                    health.set(false);
                    debug!(%err, group_id = %group_hex, "daemon SSE watch unreachable; continuing offline");
                }
                Err(_) => {
                    health.set(false);
                    debug!(
                        group_id = %group_hex,
                        timeout_secs = SSE_HEADER_TIMEOUT.as_secs(),
                        "daemon SSE watch response header timeout; reconnecting"
                    );
                }
            }

            tokio::select! {
                biased;
                _ = params.cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(max_backoff);
        }
    })
}

pub(super) fn should_wake_sync(ev: &SseEvent) -> bool {
    matches!(
        ev.event.as_deref(),
        None | Some("log_entry") | Some("directory_updated") | Some("host_shares") | Some("resync")
    )
}

fn build_signed_sse_request(
    http: &reqwest::Client,
    url: &str,
    authority: &str,
    path_and_query: &str,
    sk: &Ed25519SecretKey,
) -> Result<reqwest::RequestBuilder, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "OS CSPRNG failed generating SSE nonce".to_owned())?;
    let nonce_hex = hex::encode(nonce);
    let msg = canonical_request_auth_message(authority, "GET", path_and_query, ts, &nonce_hex, &[]);
    let sig = sk.sign(&msg);
    Ok(http
        .get(url)
        .header(header::HOST, authority)
        .header(header::ACCEPT, "text/event-stream")
        .header(HEADER_PUBKEY, sk.public_key().to_hex())
        .header(HEADER_TIMESTAMP, ts.to_string())
        .header(HEADER_NONCE, nonce_hex)
        .header(HEADER_SIGNATURE, hex::encode(sig.as_bytes())))
}

#[cfg(test)]
mod pobox_tests {
    use super::*;
    use crate::state::{
        StoredDoorSecret, list_door_index, load_door_secret, open_hot_keychain, save_door_secret,
    };

    #[test]
    fn classify_pobox_wake_routes_messaging_events_and_checks_group_id() {
        let gid = GroupId::generate().unwrap();
        let other_gid = GroupId::generate().unwrap();
        let data = serde_json::json!({ "group_id": gid.to_hex() }).to_string();
        let other_data = serde_json::json!({ "group_id": other_gid.to_hex() }).to_string();

        let mk = |name: &str, d: &str| SseEvent {
            event: Some(name.to_owned()),
            data: d.to_owned(),
        };

        assert_eq!(
            classify_pobox_wake(&mk("pobox_direct", &data), &gid),
            Some(PoboxWake::Direct)
        );
        assert_eq!(
            classify_pobox_wake(&mk("pobox_shout", &data), &gid),
            Some(PoboxWake::Shout)
        );
        assert_eq!(
            classify_pobox_wake(&mk("pobox_resync", &data), &gid),
            Some(PoboxWake::Both)
        );
        // Door drops and owner-lane events are handled separately, not by member inbox sync.
        assert_eq!(
            classify_pobox_wake(&mk("pobox_door_drop", &data), &gid),
            None
        );
        assert_eq!(classify_pobox_wake(&mk("pobox_owner", &data), &gid), None);
        // Mismatched group_id and malformed JSON are ignored fail-closed.
        assert_eq!(
            classify_pobox_wake(&mk("pobox_direct", &other_data), &gid),
            None
        );
        assert_eq!(
            classify_pobox_wake(&mk("pobox_shout", "not-json"), &gid),
            None
        );
        // PO Box events must not spuriously trigger Layer-0 sync.
        assert!(!should_wake_sync(&mk("pobox_direct", &data)));
        assert!(!should_wake_sync(&mk("pobox_shout", &data)));
        assert!(!should_wake_sync(&mk("pobox_resync", &data)));
    }

    #[test]
    fn sweep_expired_door_keys_on_startup_clears_only_expired_slots() {
        let mut rnd = [0u8; 6];
        SystemRandom::new().fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("hm-daemon-sweep-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = ClientStore::open(dir.clone()).unwrap();
        let kc = open_hot_keychain(&dir).unwrap();
        let gid = GroupId::generate().unwrap();

        let expired = StoredDoorSecret {
            door_id: [0x11; 16],
            group_id: gid,
            door_dk: vec![0xaa; 32],
            door_secret: hogman_dag::pobox::DoorSecret::from_bytes([0xbb; 16]),
            expires_at_unix: 100,
            door_open_payload_cbor: vec![1, 2],
        };
        let live = StoredDoorSecret {
            door_id: [0x22; 16],
            group_id: gid,
            door_dk: vec![0xcc; 32],
            door_secret: hogman_dag::pobox::DoorSecret::from_bytes([0xdd; 16]),
            expires_at_unix: 500,
            door_open_payload_cbor: vec![3, 4],
        };
        save_door_secret(&store, &kc, &expired).unwrap();
        save_door_secret(&store, &kc, &live).unwrap();

        sweep_expired_door_keys_on_startup(&dir, 200);
        assert!(load_door_secret(&kc, &expired.door_id).unwrap().is_none());
        assert!(load_door_secret(&kc, &live.door_id).unwrap().is_some());
        assert_eq!(list_door_index(&store).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cli2_pobox_wake_unwraps_rotated_gmk_decrypts_epoch2_shout_and_clears_stale_directory()
    {
        use std::collections::HashMap;
        use std::sync::Mutex;

        use axum::Router;
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query};
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;
        use axum::routing::get;
        use ciborium::Value;
        use hogman_dag::cbor::{CborMapBuilder, cbor_u64, encode_canonical_value_int_keys};
        use hogman_dag::pobox::{
            MailBody, MailScope, POBOX_VERSION, SignedMailPayload, seal_shout_mail,
        };
        use hogman_dag::{
            AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519Signature,
            EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp,
            MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, SignedDirectorySnapshot,
            UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop,
            sign_genesis_freshness_attestation, wrap_gmk,
        };
        use serde::Deserialize;
        use tokio::net::TcpListener;

        use crate::state::{PenClientRecord, PoboxEnvelopeStore};

        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 6];
        SystemRandom::new().fill(&mut rnd).unwrap();
        let root = std::env::temp_dir().join(format!("hm-cli2-pobox-rot-{}", hex::encode(rnd)));
        let bob_dir = root.join("bob");
        std::fs::create_dir_all(&bob_dir).unwrap();

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev_sk = Ed25519SecretKey::generate().unwrap();
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();

        // Bob's local keys persisted in bob_dir/keys.
        let bob_kc = open_hot_keychain(&bob_dir).unwrap();
        let bob_seed = ops::load_or_init_master_seed(&bob_kc).unwrap();
        let bob_sk = derive_pen_transport_key(&bob_seed, &group_id);
        let bob_pk = bob_sk.public_key();
        let bob_kem = HybridKemKeyPair::generate().unwrap();
        ops::store_device_hybrid_kem(&bob_kc, group_id, &bob_kem).unwrap();
        let bob_ek = bob_kem.public_key().unwrap();

        // Charlie (will be kicked to rotate GMK 1 -> 2).
        let charlie_sk = Ed25519SecretKey::generate().unwrap();
        let charlie_kem = HybridKemKeyPair::generate().unwrap();
        let charlie_ek = charlie_kem.public_key().unwrap();

        let gmk1 = Gmk::generate().unwrap();
        let mut dir_epoch1 = DirectorySnapshot {
            pen_name: "Epoch One".to_owned(),
            pen_slug: "rotpen".to_owned(),
            ..Default::default()
        };
        dir_epoch1.members.insert(
            owner_dev_sk.public_key(),
            MemberProfile {
                handle: "old-owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        dir_epoch1.members.insert(
            bob_pk,
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: None,
            },
        );
        dir_epoch1.members.insert(
            charlie_sk.public_key(),
            MemberProfile {
                handle: "charlie".to_owned(),
                device_name: "charlie-phone".to_owned(),
                member_id: None,
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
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
                initial_device_pubkey: owner_dev_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_dev_ek)
                    .unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &owner_dev_ek,
                    &group_id,
                    1,
                    1,
                    &owner_dev_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &dir_epoch1,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    ops::unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let mut st = AuthorityState::from_genesis(genesis.clone()).unwrap();
        let add_bob = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: st.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: bob_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: bob_ek.clone(),
                device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &bob_ek, &group_id, 1, 1, &bob_pk).unwrap(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        st.apply_entry(add_bob.clone(), None).unwrap();

        let add_charlie = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: st.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: charlie_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: charlie_ek.clone(),
                device_pop: sign_device_pop(&charlie_sk, &group_id, &charlie_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(
                    &gmk1,
                    &charlie_ek,
                    &group_id,
                    1,
                    1,
                    &charlie_sk.public_key(),
                )
                .unwrap(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        st.apply_entry(add_charlie.clone(), None).unwrap();
        let st_epoch1 = st.clone();

        // Owner rotates GMK 1 -> 2 by revoking Charlie and publishing epoch-2 directory + shout.
        let gmk2 = Gmk::generate().unwrap();
        let mut dir_epoch2 = DirectorySnapshot {
            pen_name: "Epoch Two".to_owned(),
            pen_slug: "rotpen".to_owned(),
            ..Default::default()
        };
        dir_epoch2.members.insert(
            owner_dev_sk.public_key(),
            MemberProfile {
                handle: "fresh-owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        dir_epoch2.members.insert(
            bob_pk,
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: None,
            },
        );
        let revoke_charlie = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 4,
            prev_hash: st.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: charlie_sk.public_key(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    1,
                    2,
                    4,
                    &owner_sk.public_key(),
                    &dir_epoch2,
                )
                .unwrap(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        st.apply_entry(revoke_charlie.clone(), None).unwrap();
        let st_epoch2 = st;

        let bob_wrap_epoch2 = wrap_gmk(&gmk2, &bob_ek, &group_id, 1, 2, &bob_pk)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        let signed_dir_epoch2 =
            SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 2, 1, &gmk2, &dir_epoch2)
                .unwrap()
                .to_canonical_cbor()
                .unwrap();

        let now_unix = ops::unix_now_secs();
        let mut shout_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x55; 16],
            sent_at_unix: now_unix,
            sender_pubkey: owner_dev_sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: 2,
                pinned: false,
            },
            body: MailBody::Envelope(
                hogman_dag::pobox::AppEnvelope::new(
                    hogman_dag::pobox::POBOX_APP_SHOUT,
                    b"epoch-2 shout arrived".to_vec(),
                )
                .unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        shout_payload.sign(&owner_dev_sk).unwrap();
        let shout_env = seal_shout_mail(&gmk2, &shout_payload).unwrap();
        let shout_cbor = shout_env.to_canonical_cbor().unwrap();

        // Build a mock server simulating:
        // - First GET /entries serves epoch 1 (seq 1..=3) while GET /pobox/shouts ALREADY serves
        //   the epoch-2 shout, exercising `needs_layer0_resync`!
        // - Second GET /entries serves epoch 2 (seq 1..=4), GET /wraps/1/2/<bob> serves Bob's
        //   epoch-2 WrappedGmk, and GET /directory serves epoch-2 SignedDirectorySnapshot.
        struct MockState {
            entries_calls: usize,
            epoch1_entries_json: Vec<u8>,
            epoch2_entries_json: Vec<u8>,
            wraps: HashMap<(u64, u64, String), Vec<u8>>,
            directory_cbor: Option<Vec<u8>>,
            shouts: Vec<(u64, Vec<u8>)>,
        }

        let encode_entries_json =
            |st_ref: &AuthorityState, entries: &[hogman_dag::SignedLogEntry]| -> Vec<u8> {
                let items: Vec<serde_json::Value> = entries
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "seq": e.body.seq,
                            "entry_hash": e.entry_hash().unwrap().to_hex(),
                            "owner_epoch": e.body.owner_epoch,
                            "is_spine": e.body.op.is_spine_op(),
                            "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                        })
                    })
                    .collect();
                serde_json::to_vec(&serde_json::json!({
                    "group_id": group_id.to_hex(),
                    "head_seq": st_ref.head_seq(),
                    "head_hash": st_ref.head_hash().to_hex(),
                    "owner_epoch": st_ref.owner_epoch(),
                    "recovery_epoch": st_ref.recovery_epoch(),
                    "gmk_epoch": st_ref.gmk_epoch(),
                    "frozen": st_ref.is_frozen(),
                    "plan_tier": "free",
                    "pinned_relay_url": "",
                    "allowed_relay_urls": [],
                    "entries": items,
                    "has_more": false,
                    "next_since_seq": st_ref.head_seq(),
                }))
                .unwrap()
            };

        let mut wraps = HashMap::new();
        wraps.insert((1, 2, bob_pk.to_hex()), bob_wrap_epoch2);
        let mock_state = Arc::new(Mutex::new(MockState {
            entries_calls: 0,
            epoch1_entries_json: encode_entries_json(
                &st_epoch1,
                &[genesis.clone(), add_bob.clone(), add_charlie.clone()],
            ),
            epoch2_entries_json: encode_entries_json(
                &st_epoch2,
                &[genesis, add_bob, add_charlie, revoke_charlie],
            ),
            wraps,
            directory_cbor: Some(signed_dir_epoch2),
            shouts: vec![(1, shout_cbor)],
        }));

        #[derive(Deserialize)]
        struct ShoutsQuery {
            after_seq: Option<u64>,
        }

        let s1 = Arc::clone(&mock_state);
        let s2 = Arc::clone(&mock_state);
        let s3 = Arc::clone(&mock_state);
        let s4 = Arc::clone(&mock_state);
        let app = Router::new()
            .route(
                "/v2/pens/{gid}/entries",
                get(move |AxumPath(_gid): AxumPath<String>| {
                    let st = Arc::clone(&s1);
                    async move {
                        let mut g = st.lock().unwrap();
                        g.entries_calls += 1;
                        let body = if g.entries_calls == 1 {
                            g.epoch1_entries_json.clone()
                        } else {
                            g.epoch2_entries_json.clone()
                        };
                        (
                            StatusCode::OK,
                            [(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("application/json"),
                            )],
                            body,
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/wraps/{oe}/{ge}/{pk}",
                get(
                    move |AxumPath((_gid, oe, ge, pk)): AxumPath<(String, u64, u64, String)>| {
                        let st = Arc::clone(&s2);
                        async move {
                            let g = st.lock().unwrap();
                            match g.wraps.get(&(oe, ge, pk)) {
                                Some(raw) => (
                                    StatusCode::OK,
                                    [(
                                        header::CONTENT_TYPE,
                                        HeaderValue::from_static("application/cbor"),
                                    )],
                                    Bytes::from(raw.clone()),
                                )
                                    .into_response(),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/directory",
                get(move |AxumPath(_gid): AxumPath<String>| {
                    let st = Arc::clone(&s3);
                    async move {
                        let g = st.lock().unwrap();
                        match &g.directory_cbor {
                            Some(raw) => (
                                StatusCode::OK,
                                [(
                                    header::CONTENT_TYPE,
                                    HeaderValue::from_static("application/cbor"),
                                )],
                                Bytes::from(raw.clone()),
                            )
                                .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/shouts",
                get(
                    move |AxumPath(_gid): AxumPath<String>, Query(q): Query<ShoutsQuery>| {
                        let st = Arc::clone(&s4);
                        async move {
                            let after = q.after_seq.unwrap_or(0);
                            let g = st.lock().unwrap();
                            let rows: Vec<Value> = g
                                .shouts
                                .iter()
                                .filter(|(seq, _)| *seq > after)
                                .map(|(seq, raw)| {
                                    Value::Array(vec![cbor_u64(*seq), Value::Bytes(raw.clone())])
                                })
                                .collect();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(rows));
                            let bytes = encode_canonical_value_int_keys(&map.build()).unwrap();
                            (
                                StatusCode::OK,
                                [(
                                    header::CONTENT_TYPE,
                                    HeaderValue::from_static("application/cbor"),
                                )],
                                bytes,
                            )
                                .into_response()
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let reg_url = Url::parse(&format!("http://{addr}")).unwrap();

        // Seed Bob synced at gmk_epoch=1 with stale epoch-1 directory cached locally and gmk_1 in keychain.
        let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
        ops::store_pen_gmk(&bob_kc, group_id, &gmk1).unwrap();
        let mut bob_rec = PenClientRecord::new_active(
            group_id,
            st_epoch1.genesis_hash(),
            "rotpen".to_owned(),
            "pens.example".to_owned(),
            bob_pk,
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            st_epoch1.head_seq(),
            st_epoch1.head_hash(),
            reg_url.clone(),
            Vec::new(),
            Some(dir_epoch1.clone()),
        );
        bob_rec.directory_seq = 1;
        bob_store.upsert_pen(bob_rec).unwrap();
        bob_store.save_pen_authority_log(&st_epoch1).unwrap();

        // Run PO Box wake (shout): first pass sees epoch-2 shout -> triggers needs_layer0_resync ->
        // syncs Layer-0 to seq=4/gmk_epoch=2, unwraps gmk_2, and decrypts the epoch-2 shout!
        handle_pobox_wake(&bob_dir, &group_id, &reg_url, true, PoboxWake::Shout).await;

        // 1. Bob's keychain now holds gmk_2 matching st_epoch2.key_commit().
        let unwrapped_gmk = ops::load_verified_pen_gmk(&bob_kc, &st_epoch2)
            .expect("PO Box wake must unwrap and persist rotated gmk_2");
        assert_eq!(unwrapped_gmk.as_bytes(), gmk2.as_bytes());

        // 2. Bob's inbox decrypted the epoch-2 shout.
        let bob_store_after = ClientStore::open(bob_dir.clone()).unwrap();
        let env_store = PoboxEnvelopeStore::for_store(&bob_store_after, group_id);
        let inbox = env_store.list().unwrap();
        assert_eq!(inbox.len(), 1, "epoch-2 shout must be decrypted into inbox");
        assert_eq!(inbox[0].app, hogman_dag::pobox::POBOX_APP_SHOUT);
        let msg_id = ops::pobox::parse_msg_id_hex(&inbox[0].msg_id_hex).unwrap();
        let payload = env_store
            .load_payload(&inbox[0].sender_pubkey_hex, &msg_id)
            .unwrap()
            .expect("shout payload on disk");
        assert_eq!(&*payload, b"epoch-2 shout arrived");

        // 3. CLI-1 + CLI-2: Authority log persisted at seq=4 AND stale epoch-1 directory was cleared!
        let persisted_log = bob_store_after
            .load_pen_authority_log_readonly(&group_id)
            .expect("persisted authority log must remain readable without rollback error")
            .expect("persisted authority log present");
        assert_eq!(persisted_log.head_seq(), 4);
        assert_eq!(persisted_log.gmk_epoch(), 2);
        let rec_after = bob_store_after.get_pen(&group_id).unwrap();
        assert_eq!(rec_after.gmk_epoch, 2);
        assert!(
            rec_after.directory.is_none(),
            "stale epoch-1 rec.directory MUST be cleared when gmk_epoch advances 1 -> 2"
        );
        assert_eq!(rec_after.directory_seq, 0);

        // 4. Hydrating directory from registry returns epoch-2 directory (never stale epoch-1).
        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        let hydrated_reg = ops::pobox::load_or_hydrate_directory(
            &bob_store_after,
            &bob_kc,
            &persisted_log,
            Some(&client),
            &bob_sk,
        )
        .await
        .expect("hydrate epoch-2 directory from registry");
        assert_eq!(hydrated_reg.pen_name, "Epoch Two");
        assert_eq!(
            hydrated_reg
                .members
                .get(&owner_dev_sk.public_key())
                .map(|m| m.handle.as_str()),
            Some("fresh-owner")
        );
        assert!(
            !hydrated_reg.members.contains_key(&charlie_sk.public_key()),
            "revoked member must not reappear from stale epoch-1 directory"
        );

        // 5. Even if GET /directory returns 404, Bob decrypts inline epoch-2 directory instead
        //    of reading any stale epoch-1 directory.
        mock_state.lock().unwrap().directory_cbor = None;
        let hydrated_inline = ops::pobox::load_or_hydrate_directory(
            &bob_store_after,
            &bob_kc,
            &persisted_log,
            Some(&client),
            &bob_sk,
        )
        .await
        .expect("hydrate inline epoch-2 directory on 404");
        assert_eq!(hydrated_inline.pen_name, "Epoch Two");
        assert!(
            !hydrated_inline
                .members
                .contains_key(&charlie_sk.public_key())
        );

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn host_shares_auto_republish_state_jitter_backoff_idempotency_and_clear() {
        let timing = AutoRepublishTiming::default();
        assert_eq!(timing.jitter_min, Duration::from_secs(2));
        assert_eq!(timing.jitter_max, Duration::from_secs(45));
        assert_eq!(timing.backoff_initial, Duration::from_secs(5));
        assert_eq!(timing.backoff_max, Duration::from_secs(300));

        // 1. Production jitter stays strictly within [2s, 45s].
        for _ in 0..64 {
            let j = timing.sample_jitter();
            assert!(
                j >= Duration::from_secs(2) && j <= Duration::from_secs(45),
                "jitter out of bounds: {j:?}"
            );
        }

        let now = tokio::time::Instant::now();
        let hash_a = [0x11u8; 32];
        let hash_b = [0x22u8; 32];
        let mut st = HostSharesAutoRepublishState::new(timing);

        // 2. First schedule produces a jittered deadline; repeat for same (epoch, hash) keeps it.
        let delay1 = st
            .schedule_if_needed(2, hash_a, now)
            .expect("initial schedule must arm timer");
        assert!(delay1 >= Duration::from_secs(2) && delay1 <= Duration::from_secs(45));
        let first_deadline = st.next_deadline().expect("pending deadline set");
        assert!(
            st.schedule_if_needed(2, hash_a, now + Duration::from_secs(1))
                .is_none(),
            "duplicate schedule for identical (epoch, hash) must preserve original deadline"
        );
        assert_eq!(st.next_deadline(), Some(first_deadline));

        // 3. Bounded exponential backoff: 5s -> 10s -> 20s -> 40s -> 80s -> 160s -> 300s -> 300s.
        let expected_backoffs = [5, 10, 20, 40, 80, 160, 300, 300];
        for secs in expected_backoffs {
            let got = st.record_transient_failure(2, hash_a, now);
            assert_eq!(got, Duration::from_secs(secs));
        }

        // 4. Epoch advance resets backoff cleanly.
        assert!(st.schedule_if_needed(3, hash_a, now).is_some());
        assert_eq!(
            st.record_transient_failure(3, hash_a, now),
            Duration::from_secs(5)
        );

        // 5. Recording success makes subsequent schedules for the same (epoch, hash) no-ops!
        st.record_published(3, hash_a);
        assert!(st.is_already_published(3, hash_a));
        assert!(st.next_deadline().is_none());
        assert!(st.schedule_if_needed(3, hash_a, now).is_none());
        assert!(st.next_deadline().is_none());

        // 6. Content change or epoch advance re-arms; clear_pending_and_backoff stops retries!
        assert!(st.schedule_if_needed(3, hash_b, now).is_some());
        assert!(st.next_deadline().is_some());
        st.clear_pending_and_backoff();
        assert!(st.next_deadline().is_none());
        assert_eq!(
            st.record_transient_failure(3, hash_b, now),
            Duration::from_secs(5),
            "clear_pending_and_backoff must reset backoff cleanly"
        );
        st.clear_pending_and_backoff();
        assert!(st.next_deadline().is_none());
    }

    #[test]
    fn startup_legacy_pobox_migration_migrates_active_pens_and_survives_corrupt_pen() {
        use crate::state::{
            PenClientRecord, PoboxEnvelopeStore, atomic_write_private,
        };
        use hogman_dag::{Ed25519SecretKey, EntryHash};

        let mut rnd = [0u8; 6];
        SystemRandom::new().fill(&mut rnd).unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-daemon-legacy-mig-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let now = 1_750_000_000i64;

        let gid_good = GroupId::generate().unwrap();
        let gid_bad = GroupId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        for (gid, slug) in [(gid_good, "good-pen"), (gid_bad, "bad-pen")] {
            store
                .upsert_pen(PenClientRecord::new_active(
                    gid,
                    EntryHash::from_bytes([0x21; 32]),
                    slug.to_owned(),
                    "p.hogpen.network".to_owned(),
                    pk,
                    pk,
                    pk,
                    1,
                    1,
                    1,
                    1,
                    EntryHash::from_bytes([0x21; 32]),
                    Url::parse("https://registry.example").unwrap(),
                    vec![],
                    None,
                ))
                .unwrap();
        }
        drop(store);

        let good_inbox = state_dir
            .join("pobox")
            .join(gid_good.to_hex())
            .join("inbox.json");
        let bad_inbox = state_dir
            .join("pobox")
            .join(gid_bad.to_hex())
            .join("inbox.json");
        let msg_id_hex = hex::encode([0x44u8; 16]);
        atomic_write_private(
            &good_inbox,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "shout_cursor": 4,
                "entries": [{
                    "kind": "direct_text",
                    "sender_pubkey_hex": pk.to_hex(),
                    "msg_id_hex": msg_id_hex,
                    "sent_at_unix": now - 10,
                    "received_at_unix": now - 5,
                    "body_text": "startup migrated"
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        atomic_write_private(&bad_inbox, b"{corrupt legacy json").unwrap();

        // Must migrate good_pen cleanly and warn without panicking/aborting on bad_pen.
        migrate_legacy_pobox_files_on_startup(&state_dir, now);

        assert!(!good_inbox.exists(), "good legacy inbox.json must be wiped");
        assert!(
            bad_inbox.exists(),
            "corrupt legacy inbox.json must remain untouched"
        );
        let good_store = PoboxEnvelopeStore::new(&state_dir, gid_good);
        let items = good_store.list().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].msg_id_hex, msg_id_hex);
        assert_eq!(good_store.shout_cursor().unwrap(), 4);

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn startup_sweeps_retired_agent_results_and_isolates_corrupt_legacy_inbox_from_valid_sent() {
        use crate::state::{PenClientRecord, PoboxEnvelopeStore, atomic_write_private};
        use hogman_dag::{Ed25519SecretKey, EntryHash};

        let mut rnd = [0u8; 6];
        SystemRandom::new().fill(&mut rnd).unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-daemon-agent-res-sweep-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let now = 1_750_000_000i64;

        let gid = GroupId::generate().unwrap();
        let orphan_gid = GroupId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        store
            .upsert_pen(PenClientRecord::new_active(
                gid,
                EntryHash::from_bytes([0x22; 32]),
                "mixed-pen".to_owned(),
                "p.hogpen.network".to_owned(),
                pk,
                pk,
                pk,
                1,
                1,
                1,
                1,
                EntryHash::from_bytes([0x22; 32]),
                Url::parse("https://registry.example").unwrap(),
                vec![],
                None,
            ))
            .unwrap();
        drop(store);

        let pen_pobox = state_dir.join("pobox").join(gid.to_hex());
        let bad_inbox = pen_pobox.join("inbox.json");
        let good_sent = pen_pobox.join("sent_dms.json");
        atomic_write_private(&bad_inbox, b"{corrupt}").unwrap();
        atomic_write_private(
            &good_sent,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "msg_id_hex": hex::encode([0x55u8; 16]),
                    "recipient": "bob",
                    "sent_at_unix": now - 10,
                    "body_text": "startup migrated sent echo",
                    "delivered_devices": 1
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let active_ar = pen_pobox.join("agent_results");
        let orphan_ar = state_dir
            .join("pobox")
            .join(orphan_gid.to_hex())
            .join("agent_results");
        std::fs::create_dir_all(&active_ar).unwrap();
        std::fs::create_dir_all(&orphan_ar).unwrap();
        std::fs::write(active_ar.join("a.bin"), b"active-blob").unwrap();
        std::fs::write(orphan_ar.join("b.bin"), b"orphan-blob").unwrap();

        sweep_retired_agent_results_on_startup(&state_dir);
        migrate_legacy_pobox_files_on_startup(&state_dir, now);

        assert!(!active_ar.exists(), "active pen agent_results/ must be removed");
        assert!(!orphan_ar.exists(), "orphan pen agent_results/ must be removed");
        assert!(bad_inbox.exists(), "corrupt inbox.json must remain untouched");
        assert!(!good_sent.exists(), "valid sent_dms.json must be migrated & wiped");
        let sent = PoboxEnvelopeStore::new(&state_dir, gid).list_sent().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].body_text, "startup migrated sent echo");

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
