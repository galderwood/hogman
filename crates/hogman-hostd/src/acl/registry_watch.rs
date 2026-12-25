use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hogman_dag::{
    CanonicalCbor, CheckpointBlob, DagError, Ed25519SecretKey, EntryHash, LogOp, RevocationAck,
    SignedLogEntry,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::bootstrap::{
    MAX_REGISTRY_ENTRIES_PAGES, REGISTRY_UNARY_REQUEST_TIMEOUT, SyncBudget,
    advance_pagination_cursor, decode_verified_inline_checkpoint_blob, fetch_entries_page_bounded,
    read_bounded_http_body,
};
pub use super::bootstrap::{
    MAX_TOTAL_BOOTSTRAP_BYTES, MAX_TOTAL_BOOTSTRAP_ENTRIES, bootstrap_authority_log_from_registry,
    bootstrap_authority_log_from_registry_with_limit,
};
use super::controller::AclController;
use super::push::{LogPushItem, MAX_LOG_PUSH_FRAME_BYTES};
use super::sse::{
    SseMessage, SseStreamParser, attach_registry_auth_headers, normalized_url_authority,
};
use crate::config::RegistryWatchConfig;
use crate::{HostdError, Result};

/// Default page size requested from `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=<n>`.
pub const DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT: usize = 200;

/// Threshold in seconds after which a silent/unsynced `hogman-registry` watch stream fails
/// watch liveness and emits a rate-limited warning (`#4680` §3).
///
/// Tracks **registry watch liveness** (detecting disconnects and silent stream stalls), NOT
/// revocation latency against a withholding registry.
pub const REGISTRY_WATCH_STALE_WARN_SECS: u64 = 30;

/// Maximum time to wait for the `hogman-registry` SSE watch stream HTTP response headers.
pub const REGISTRY_SSE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum idle time between incoming SSE stream chunks before closing and reconnecting.
pub const REGISTRY_SSE_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(90);

/// Snapshot of `hogman-hostd`'s `hogman-registry` watch liveness state (`#4680` §3).
///
/// Reflects stream liveness only; it does not bound revocation latency if a registry
/// withholds Layer-0 entries while continuing to send keepalives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryWatchStatus {
    /// Whether the watch loop currently considers the registry stream connected.
    pub connected: bool,
    /// Elapsed duration since the last successful registry sync, watch heartbeat, or applied event.
    pub elapsed_since_sync: Duration,
    /// `true` when disconnected or `elapsed_since_sync > stale_threshold`.
    pub is_stale: bool,
    /// Total number of rate-limited watch liveness warnings emitted so far.
    pub warn_count: u64,
    /// Unix timestamp (seconds) of the last successful sync/heartbeat, if any.
    pub last_sync_unix: Option<u64>,
}

#[derive(Debug)]
struct FreshnessInner {
    last_registry_sync_at: Instant,
    last_sync_unix: Option<u64>,
    connected: bool,
    last_warn_at: Option<Instant>,
    warn_count: u64,
}

/// Tracks `hogman-hostd`'s `hogman-registry` watch liveness (`last_registry_sync_at`) and
/// emits rate-limited `tracing::warn!` alerts whenever the watch stream disconnects or goes
/// longer than [`REGISTRY_WATCH_STALE_WARN_SECS`] without a successful sync/heartbeat (`#4680` §3).
///
/// Watch liveness detects disconnects and silent stream stalls; it does **not** bound
/// revocation latency against a registry that withholds Layer-0 entries.
#[derive(Debug)]
pub struct RegistryWatchFreshness {
    stale_threshold: Duration,
    warn_interval: Duration,
    inner: Mutex<FreshnessInner>,
}

impl Default for RegistryWatchFreshness {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryWatchFreshness {
    /// Creates a new freshness tracker using [`REGISTRY_WATCH_STALE_WARN_SECS`] for both
    /// the staleness threshold and warning rate-limit interval.
    pub fn new() -> Self {
        let d = Duration::from_secs(REGISTRY_WATCH_STALE_WARN_SECS);
        Self::with_thresholds(d, d)
    }

    /// Creates a freshness tracker with explicit `stale_threshold` and `warn_interval`.
    pub fn with_thresholds(stale_threshold: Duration, warn_interval: Duration) -> Self {
        Self::with_thresholds_at(stale_threshold, warn_interval, Instant::now())
    }

    /// Creates a freshness tracker anchored at an explicit [`Instant`] (for deterministic tests).
    pub fn with_thresholds_at(
        stale_threshold: Duration,
        warn_interval: Duration,
        now: Instant,
    ) -> Self {
        Self {
            stale_threshold,
            warn_interval,
            inner: Mutex::new(FreshnessInner {
                last_registry_sync_at: now,
                last_sync_unix: None,
                connected: true,
                last_warn_at: None,
                warn_count: 0,
            }),
        }
    }

    /// Returns the configured staleness threshold.
    pub const fn stale_threshold(&self) -> Duration {
        self.stale_threshold
    }

    /// Returns the [`Instant`] of the last successful registry sync or heartbeat.
    pub fn last_registry_sync_at(&self) -> Instant {
        self.inner.lock().expect("poisoned").last_registry_sync_at
    }

    /// Returns the total number of rate-limited stale/disconnected warnings emitted so far.
    pub fn warn_count(&self) -> u64 {
        self.inner.lock().expect("poisoned").warn_count
    }

    /// Records that the SSE watch HTTP stream connected (`2xx`), refreshing `last_registry_sync_at`
    /// while preserving the warning rate-limit window against flapping `200 -> EOF` streams.
    pub fn record_connected(&self) {
        self.record_connected_at(Instant::now());
    }

    /// Deterministic variant of [`Self::record_connected`] at an explicit [`Instant`].
    pub fn record_connected_at(&self, now: Instant) {
        let mut inner = self.inner.lock().expect("poisoned");
        inner.last_registry_sync_at = now;
        inner.last_sync_unix = Some(current_unix_secs());
        inner.connected = true;
    }

    /// Records a successful registry sync, watch heartbeat, or verified Layer-0 event,
    /// clearing any stale/disconnected state and resetting the warning rate-limiter.
    pub fn record_sync(&self) {
        self.record_sync_at(Instant::now());
    }

    /// Deterministic variant of [`Self::record_sync`] at an explicit [`Instant`].
    pub fn record_sync_at(&self, now: Instant) {
        let mut inner = self.inner.lock().expect("poisoned");
        inner.last_registry_sync_at = now;
        inner.last_sync_unix = Some(current_unix_secs());
        inner.connected = true;
        inner.last_warn_at = None;
    }

    /// Records a watch disconnect/error and emits a rate-limited warning. Returns `true`
    /// iff a warning was emitted.
    pub fn record_disconnect(&self, reason: &str) -> bool {
        self.record_disconnect_at(Instant::now(), reason)
    }

    /// Deterministic variant of [`Self::record_disconnect`] at an explicit [`Instant`].
    pub fn record_disconnect_at(&self, now: Instant, reason: &str) -> bool {
        let mut inner = self.inner.lock().expect("poisoned");
        inner.connected = false;
        let should_warn = inner
            .last_warn_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= self.warn_interval);
        if !should_warn {
            return false;
        }
        let elapsed_secs = now
            .saturating_duration_since(inner.last_registry_sync_at)
            .as_secs();
        warn!(
            elapsed_secs,
            reason,
            "hogman-hostd registry watch liveness stalled/disconnected for {elapsed_secs}s (check direct egress/proxy — hogman-hostd ignores ambient proxy env vars); watch liveness does not bound revocation latency if a registry withholds entries"
        );
        inner.last_warn_at = Some(now);
        inner.warn_count = inner.warn_count.saturating_add(1);
        true
    }

    /// Checks whether the watch is currently disconnected or has exceeded `stale_threshold`
    /// since the last successful sync/heartbeat, emitting a rate-limited warning if so.
    /// Returns `true` iff a warning was emitted.
    pub fn check_and_warn(&self) -> bool {
        self.check_and_warn_at(Instant::now())
    }

    /// Deterministic variant of [`Self::check_and_warn`] at an explicit [`Instant`].
    pub fn check_and_warn_at(&self, now: Instant) -> bool {
        let mut inner = self.inner.lock().expect("poisoned");
        let elapsed = now.saturating_duration_since(inner.last_registry_sync_at);
        let is_stale = !inner.connected || elapsed > self.stale_threshold;
        if !is_stale {
            return false;
        }
        let should_warn = inner
            .last_warn_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= self.warn_interval);
        if !should_warn {
            return false;
        }
        let elapsed_secs = elapsed.as_secs();
        let reason = if inner.connected {
            "no registry sync or heartbeat within threshold"
        } else {
            "registry watch disconnected"
        };
        warn!(
            elapsed_secs,
            reason,
            "hogman-hostd registry watch liveness stalled/disconnected for {elapsed_secs}s (check direct egress/proxy — hogman-hostd ignores ambient proxy env vars); watch liveness does not bound revocation latency if a registry withholds entries"
        );
        inner.last_warn_at = Some(now);
        inner.warn_count = inner.warn_count.saturating_add(1);
        true
    }

    /// Returns a snapshot of the current watch liveness status.
    pub fn status(&self) -> RegistryWatchStatus {
        self.status_at(Instant::now())
    }

    /// Deterministic variant of [`Self::status`] at an explicit [`Instant`].
    pub fn status_at(&self, now: Instant) -> RegistryWatchStatus {
        let inner = self.inner.lock().expect("poisoned");
        let elapsed_since_sync = now.saturating_duration_since(inner.last_registry_sync_at);
        let is_stale = !inner.connected || elapsed_since_sync > self.stale_threshold;
        RegistryWatchStatus {
            connected: inner.connected,
            elapsed_since_sync,
            is_stale,
            warn_count: inner.warn_count,
            last_sync_unix: inner.last_sync_unix,
        }
    }

    /// Returns `true` iff the watch is currently disconnected or past `stale_threshold`.
    pub fn is_stale(&self) -> bool {
        self.is_stale_at(Instant::now())
    }

    /// Deterministic variant of [`Self::is_stale`] at an explicit [`Instant`].
    pub fn is_stale_at(&self, now: Instant) -> bool {
        self.status_at(now).is_stale
    }

    fn next_check_delay(&self) -> Duration {
        let now = Instant::now();
        let inner = self.inner.lock().expect("poisoned");
        let elapsed = now.saturating_duration_since(inner.last_registry_sync_at);
        let is_stale = !inner.connected || elapsed > self.stale_threshold;
        let margin = Duration::from_millis(10);
        if !is_stale {
            self.stale_threshold
                .saturating_sub(elapsed)
                .saturating_add(margin)
        } else if let Some(prev_warn) = inner.last_warn_at {
            let since_warn = now.saturating_duration_since(prev_warn);
            self.warn_interval.saturating_sub(since_warn).max(margin)
        } else {
            margin
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn send_revocation_ack_to_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    ack: &RevocationAck,
) {
    let ack_cbor = match ack.to_canonical_cbor() {
        Ok(cbor) => cbor,
        Err(err) => {
            warn!(%err, "failed encoding registry revocation-ack CBOR");
            return;
        }
    };
    let ack_path = format!("/v2/pens/{group_hex}/revocation-ack");
    let ack_url = format!(
        "{}{ack_path}",
        config.registry_url.as_str().trim_end_matches('/')
    );
    let req = match attach_registry_auth_headers(
        http_client
            .put(&ack_url)
            .timeout(REGISTRY_UNARY_REQUEST_TIMEOUT)
            .header(http::header::CONTENT_TYPE, "application/cbor"),
        acl.host_sk.as_ref(),
        authority,
        "PUT",
        &ack_path,
        &ack_cbor,
    ) {
        Ok(req) => req,
        Err(err) => {
            warn!(%err, "refusing to send registry revocation-ack after CSPRNG nonce failure");
            return;
        }
    };
    match req.body(ack_cbor).send().await {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            warn!(
                status = %resp.status(),
                "registry revocation-ack returned non-2xx HTTP status"
            );
        }
        Err(err) => {
            warn!(%err, "failed sending registry revocation-ack");
        }
    }
}

pub(super) async fn fetch_checkpoint_blob_with_sk(
    host_sk: Option<&Ed25519SecretKey>,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    blob_hash: &EntryHash,
    max_bytes: usize,
) -> Result<(CheckpointBlob, usize)> {
    let path_and_query = format!("/v2/pens/{group_hex}/checkpoints/{}", blob_hash.to_hex());
    let url = format!(
        "{}{path_and_query}",
        config.registry_url.as_str().trim_end_matches('/')
    );
    let req = attach_registry_auth_headers(
        http_client
            .get(&url)
            .timeout(REGISTRY_UNARY_REQUEST_TIMEOUT),
        host_sk,
        authority,
        "GET",
        &path_and_query,
        &[],
    )?;
    let resp = req.send().await.map_err(|err| {
        HostdError::Upstream(format!(
            "failed fetching checkpoint blob from registry: {err}"
        ))
    })?;
    if !resp.status().is_success() {
        return Err(HostdError::Upstream(format!(
            "registry checkpoint fetch returned HTTP {}",
            resp.status()
        )));
    }
    let bytes = read_bounded_http_body(resp, max_bytes.min(MAX_LOG_PUSH_FRAME_BYTES)).await?;
    let blob = CheckpointBlob::from_canonical_cbor(&bytes)?;
    let actual_hash = blob.blob_hash()?;
    if actual_hash != *blob_hash {
        return Err(HostdError::Protocol(format!(
            "registry checkpoint blob hash mismatch: expected {}, got {}",
            blob_hash.to_hex(),
            actual_hash.to_hex()
        )));
    }
    Ok((blob, bytes.len()))
}

async fn fetch_checkpoint_blob_from_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    blob_hash: &EntryHash,
    max_bytes: usize,
) -> Result<(CheckpointBlob, usize)> {
    fetch_checkpoint_blob_with_sk(
        acl.host_sk.as_ref(),
        config,
        http_client,
        group_hex,
        authority,
        blob_hash,
        max_bytes,
    )
    .await
}

/// Performs a paginated catch-up refetch via
/// `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=200` and applies every
/// fetched page in strict sequence order (`#4322 #4`, `#4324`).
///
/// Signs each page's exact `authority` + `path_and_query`, enforces cumulative byte and entry
/// caps across pages, strictly verifies entry signatures before fetching any checkpoint blob,
/// verifies Genesis pin and monotonic `min_owner_epoch` fail-closed, guards against pagination
/// stalls/infinite loops, and posts the resulting signed [`RevocationAck`].
pub async fn refetch_entries_from_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    since_seq: u64,
) -> Result<usize> {
    refetch_entries_from_registry_with_limit(
        acl,
        config,
        http_client,
        group_hex,
        authority,
        since_seq,
        DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT,
    )
    .await
}

/// Same as [`refetch_entries_from_registry`] with an explicit per-page `limit` (`1..=500`).
pub async fn refetch_entries_from_registry_with_limit(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    since_seq: u64,
    page_limit: usize,
) -> Result<usize> {
    refetch_entries_from_registry_with_caps(
        acl,
        config,
        http_client,
        group_hex,
        authority,
        since_seq,
        page_limit,
        MAX_TOTAL_BOOTSTRAP_ENTRIES,
        MAX_TOTAL_BOOTSTRAP_BYTES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn refetch_entries_from_registry_with_caps(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    since_seq: u64,
    page_limit: usize,
    max_total_entries: usize,
    max_total_bytes: usize,
) -> Result<usize> {
    let limit = page_limit.clamp(1, 500);
    let mut cursor = since_seq;
    let mut budget = SyncBudget::new(max_total_entries, max_total_bytes, "registry resync");
    let mut total_applied = 0usize;
    let mut last_ack: Option<RevocationAck> = None;
    let mut saw_any_entry = false;
    let mut max_fetched_owner_epoch = 0u64;

    for page_idx in 0..MAX_REGISTRY_ENTRIES_PAGES {
        let parsed = fetch_entries_page_bounded(
            acl.host_sk.as_ref(),
            &config.registry_url,
            http_client,
            group_hex,
            authority,
            cursor,
            limit,
            &mut budget,
        )
        .await?;

        let max_page_seq = parsed.entries.last().map(|e| e.seq);
        let current_head_seq = acl.head_seq().await;
        let mut batch: Vec<(SignedLogEntry, Option<CheckpointBlob>)> =
            Vec::with_capacity(parsed.entries.len());
        for item in parsed.entries {
            let raw_entry = hex::decode(&item.entry_cbor_hex).map_err(|err| {
                HostdError::Protocol(format!("invalid entry_cbor_hex at seq {}: {err}", item.seq))
            })?;
            let entry = SignedLogEntry::from_canonical_cbor(&raw_entry)?;
            entry.verify_signatures_strict()?;
            if entry.body.seq != item.seq {
                return Err(HostdError::Protocol(format!(
                    "registry resync seq mismatch: envelope {} != entry {}",
                    item.seq, entry.body.seq
                )));
            }
            if entry.body.group_id != acl.group_id() {
                return Err(HostdError::Forbidden(
                    "refetched Layer-0 entry group_id does not match hosted pen".to_owned(),
                ));
            }
            if entry.body.seq == 1 {
                acl.verify_genesis_entry_matches_pin(&entry)?;
            }
            saw_any_entry = true;
            max_fetched_owner_epoch = max_fetched_owner_epoch.max(entry.body.owner_epoch);
            let blob = if let LogOp::EmitCheckpoint(ref cp_op) = entry.body.op {
                if let Some(ref bhex) = item.checkpoint_blob_cbor_hex {
                    Some(decode_verified_inline_checkpoint_blob(
                        entry.body.seq,
                        &cp_op.checkpoint_blob_hash,
                        bhex,
                    )?)
                } else if entry.body.seq > current_head_seq {
                    let rem = budget.remaining_bytes();
                    if rem == 0 {
                        return Err(HostdError::Protocol(format!(
                            "registry resync exceeded cumulative {max_total_bytes} byte limit"
                        )));
                    }
                    let (cp_blob, blob_len) = fetch_checkpoint_blob_from_registry(
                        acl,
                        config,
                        http_client,
                        group_hex,
                        authority,
                        &cp_op.checkpoint_blob_hash,
                        rem,
                    )
                    .await?;
                    budget.record_bytes(blob_len)?;
                    Some(cp_blob)
                } else {
                    None
                }
            } else {
                None
            };
            batch.push((entry, blob));
        }

        if !batch.is_empty() {
            let (outcomes, ack) = acl.ingest_log_batch(batch).await?;
            total_applied = total_applied.saturating_add(outcomes.len());
            if !outcomes.is_empty() && ack.is_some() {
                last_ack = ack;
            }
        }

        if !parsed.has_more {
            break;
        }
        cursor = advance_pagination_cursor(
            budget.label,
            cursor,
            page_idx,
            max_page_seq,
            parsed.next_since_seq,
        )?;
    }

    // If a full since_seq=0 sync completed with entries whose highest owner_epoch is below
    // our monotonic floor, reject the retired-owner fork fail-closed!
    if since_seq == 0 && saw_any_entry && max_fetched_owner_epoch < acl.min_owner_epoch() {
        return Err(HostdError::Dag(DagError::RollbackRejected(format!(
            "registry full sync max owner_epoch {max_fetched_owner_epoch} is below pinned min_owner_epoch {}",
            acl.min_owner_epoch()
        ))));
    }

    acl.verify_pinned_state().await?;
    acl.registry_watch_freshness().record_sync();

    if total_applied > 0
        && let Some(ref ack) = last_ack
    {
        send_revocation_ack_to_registry(acl, config, http_client, group_hex, authority, ack).await;
    }
    Ok(total_applied)
}

async fn trigger_catchup_resync(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    reason: &str,
) -> bool {
    let head_seq = acl.head_seq().await;
    warn!(
        head_seq,
        reason, "triggering catch-up refetch via GET /v2/pens/.../entries?since_seq"
    );
    match refetch_entries_from_registry(acl, config, http_client, group_hex, authority, head_seq)
        .await
    {
        Ok(applied) if applied > 0 => {
            debug!(applied, "registry resync catch-up applied missed entries");
            true
        }
        Ok(_) => true,
        Err(err) => {
            warn!(%err, head_seq, "catch-up resync failed; attempting since_seq=0 fallback");
            if head_seq > 0 {
                match refetch_entries_from_registry(
                    acl,
                    config,
                    http_client,
                    group_hex,
                    authority,
                    0,
                )
                .await
                {
                    Ok(_) => true,
                    Err(fallback_err) => {
                        warn!(%fallback_err, "full since_seq=0 resync fallback failed");
                        false
                    }
                }
            } else {
                false
            }
        }
    }
}

/// Persistent `hogman-registry` SSE watch loop (local-first: zero cloud kill-switch).
///
/// Connects to `{registry_url}/v2/pens/{group_id_hex}/watch?since_seq={head_seq}` with
/// 7-line Ed25519 request-proof headers signed by `host_sk` and matching `Host` header,
/// consumes SSE `event:` / `data:` frames (failing closed if any frame exceeds 4 MiB),
/// automatically catches up via `GET /v2/pens/{group_id_hex}/entries?since_seq={head_seq}`
/// on `event: resync` or any seq/`prev_hash` gap, applies entries through [`AclController`],
/// and sends signed [`RevocationAck`] CBOR receipts back via
/// `PUT {registry_url}/v2/pens/{group_id_hex}/revocation-ack`.
///
/// Tracks **registry watch liveness** on [`AclController::registry_watch_freshness`] and emits
/// a rate-limited `tracing::warn!` whenever the watch disconnects or exceeds
/// [`REGISTRY_WATCH_STALE_WARN_SECS`] without a successful sync/heartbeat (`#4680` §3).
/// Watch liveness detects disconnects and silent stream stalls; it does not bound revocation
/// latency if a registry withholds Layer-0 entries.
/// If the registry is unreachable, retries with bounded exponential backoff while `hostd`
/// continues serving local peers uninterrupted.
pub fn spawn_registry_watch_loop(
    acl: Arc<AclController>,
    config: RegistryWatchConfig,
    http_client: reqwest::Client,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let freshness = Arc::clone(acl.registry_watch_freshness());
    spawn_registry_watch_loop_with_freshness(acl, config, http_client, freshness, cancel)
}

/// Same as [`spawn_registry_watch_loop`] with an explicit [`RegistryWatchFreshness`] tracker
/// (allowing custom staleness/rate-limit thresholds in tests).
pub fn spawn_registry_watch_loop_with_freshness(
    acl: Arc<AclController>,
    config: RegistryWatchConfig,
    http_client: reqwest::Client,
    freshness: Arc<RegistryWatchFreshness>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    spawn_registry_watch_loop_with_freshness_and_timeouts(
        acl,
        config,
        http_client,
        freshness,
        REGISTRY_SSE_CONNECT_TIMEOUT,
        REGISTRY_SSE_IDLE_READ_TIMEOUT,
        cancel,
    )
}

pub(super) fn spawn_registry_watch_loop_with_freshness_and_timeouts(
    acl: Arc<AclController>,
    config: RegistryWatchConfig,
    http_client: reqwest::Client,
    freshness: Arc<RegistryWatchFreshness>,
    sse_connect_timeout: Duration,
    sse_idle_timeout: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = config.validate(false) {
            warn!(%err, "refusing to start registry watch loop with invalid registry_url");
            return;
        }
        let authority = match normalized_url_authority(&config.registry_url) {
            Ok(a) => a,
            Err(err) => {
                warn!(%err, "refusing to start registry watch loop: missing URL authority");
                return;
            }
        };

        let group_hex = hex::encode(acl.group_id().as_bytes());
        let min_backoff = Duration::from_millis(config.initial_backoff_ms.max(100));
        let max_backoff = Duration::from_millis(config.max_backoff_ms.max(1_000));
        let mut backoff = min_backoff;
        let self_revoked = acl.self_revoked_token();

        loop {
            if cancel.is_cancelled()
                || acl.is_self_revoked()
                || acl.is_unverified_fail_closed()
                || acl.is_stopped()
            {
                break;
            }

            let since_seq = acl.head_seq().await;
            let watch_path_and_query = format!("/v2/pens/{group_hex}/watch?since_seq={since_seq}");
            let watch_url = format!(
                "{}{watch_path_and_query}",
                config.registry_url.as_str().trim_end_matches('/')
            );

            debug!(url = %watch_url, since_seq, "connecting to hogman-registry SSE watch stream");

            let req = match attach_registry_auth_headers(
                http_client
                    .get(&watch_url)
                    .header(http::header::ACCEPT, "text/event-stream"),
                acl.host_sk.as_ref(),
                &authority,
                "GET",
                &watch_path_and_query,
                &[],
            ) {
                Ok(req) => Some(req),
                Err(err) => {
                    warn!(
                        %err,
                        "refusing to connect registry watch stream after CSPRNG nonce failure"
                    );
                    freshness.record_disconnect("CSPRNG nonce failure");
                    None
                }
            };

            if let Some(req) = req {
                let resp_fut = req.send();
                tokio::pin!(resp_fut);
                let connect_deadline = tokio::time::sleep(sse_connect_timeout);
                tokio::pin!(connect_deadline);
                let resp = loop {
                    let check_delay = freshness.next_check_delay();
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        _ = self_revoked.cancelled() => return,
                        _ = &mut connect_deadline => {
                            warn!(
                                timeout_secs = sse_connect_timeout.as_secs(),
                                "registry watch SSE connect/header response timed out; continuing local-first service"
                            );
                            freshness.record_disconnect("SSE connect timed out");
                            break None;
                        }
                        _ = tokio::time::sleep(check_delay) => {
                            freshness.check_and_warn();
                        }
                        r = &mut resp_fut => break Some(r),
                    }
                };

                match resp {
                    Some(Ok(mut r)) if r.status().is_success() => {
                        backoff = min_backoff;
                        freshness.record_connected();
                        let mut parser = SseStreamParser::new(MAX_LOG_PUSH_FRAME_BYTES);
                        let mut idle_deadline = Box::pin(tokio::time::sleep(sse_idle_timeout));

                        loop {
                            let check_delay = freshness.next_check_delay();
                            let next_chunk = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return,
                                _ = self_revoked.cancelled() => return,
                                _ = &mut idle_deadline => {
                                    warn!(
                                        timeout_secs = sse_idle_timeout.as_secs(),
                                        "registry watch SSE stream idle read timed out; closing stream and reconnecting"
                                    );
                                    freshness.record_disconnect("SSE stream idle timeout");
                                    break;
                                }
                                _ = tokio::time::sleep(check_delay) => {
                                    freshness.check_and_warn();
                                    continue;
                                }
                                c = r.chunk() => c,
                            };
                            match next_chunk {
                                Ok(Some(bytes)) => {
                                    let got_bytes = !bytes.is_empty();
                                    match parser.push_bytes(&bytes) {
                                        Ok(messages) => {
                                            if parser.take_keepalive_count() > 0 {
                                                freshness.record_sync();
                                            }
                                            for msg in messages {
                                                let synced = tokio::select! {
                                                    biased;
                                                    _ = cancel.cancelled() => return,
                                                    _ = self_revoked.cancelled() => return,
                                                    synced = handle_sse_message(
                                                        &acl,
                                                        &config,
                                                        &http_client,
                                                        &group_hex,
                                                        &authority,
                                                        msg,
                                                    ) => synced,
                                                };
                                                if synced {
                                                    freshness.record_sync();
                                                }
                                            }
                                            if got_bytes {
                                                idle_deadline.as_mut().reset(
                                                    tokio::time::Instant::now() + sse_idle_timeout,
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            warn!(
                                                %err,
                                                "registry watch SSE frame failed validation (e.g. > 4 MiB); closing stream fail-closed and reconnecting"
                                            );
                                            freshness
                                                .record_disconnect("SSE frame validation failed");
                                            break;
                                        }
                                    }
                                }
                                Ok(None) => {
                                    match parser.finish() {
                                        Ok(messages) => {
                                            if parser.take_keepalive_count() > 0 {
                                                freshness.record_sync();
                                            }
                                            for msg in messages {
                                                let synced = tokio::select! {
                                                    biased;
                                                    _ = cancel.cancelled() => return,
                                                    _ = self_revoked.cancelled() => return,
                                                    synced = handle_sse_message(
                                                        &acl,
                                                        &config,
                                                        &http_client,
                                                        &group_hex,
                                                        &authority,
                                                        msg,
                                                    ) => synced,
                                                };
                                                if synced {
                                                    freshness.record_sync();
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            warn!(%err, "registry watch trailing SSE frame failed validation");
                                        }
                                    }
                                    freshness.record_disconnect("SSE stream closed (EOF)");
                                    break;
                                }
                                Err(err) => {
                                    warn!(%err, "registry watch stream read error; will reconnect");
                                    freshness.record_disconnect("SSE stream read error");
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(r)) => {
                        let status = r.status();
                        warn!(
                            %status,
                            "registry watch stream returned non-2xx; continuing local-first service"
                        );
                        freshness.record_disconnect(&format!("HTTP {status}"));
                    }
                    Some(Err(err)) => {
                        warn!(
                            %err,
                            "registry watch stream unreachable; continuing local-first service (zero cloud kill-switch)"
                        );
                        freshness.record_disconnect("registry unreachable");
                    }
                    None => {}
                }
            }

            let sleep_fut = tokio::time::sleep(backoff);
            tokio::pin!(sleep_fut);
            loop {
                let check_delay = freshness.next_check_delay();
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = self_revoked.cancelled() => return,
                    _ = &mut sleep_fut => break,
                    _ = tokio::time::sleep(check_delay) => {
                        freshness.check_and_warn();
                    }
                }
            }
            backoff = (backoff * 2).min(max_backoff);
        }
    })
}

async fn handle_sse_message(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    msg: SseMessage,
) -> bool {
    match msg.event.as_deref() {
        Some("heartbeat" | "keepalive" | "ping") => return true,
        Some("resync") => {
            return trigger_catchup_resync(
                acl,
                config,
                http_client,
                group_hex,
                authority,
                "SSE event: resync",
            )
            .await;
        }
        None | Some("log_entry") => {}
        Some(other) => {
            debug!(
                event = other,
                "ignoring unknown non-log_entry SSE event from registry watch"
            );
            return false;
        }
    }

    let json_payload = msg.data.trim();
    if json_payload.is_empty() {
        return false;
    }
    let item: LogPushItem = match serde_json::from_str(json_payload) {
        Ok(i) => i,
        Err(err) => {
            warn!(%err, "ignoring malformed registry watch frame");
            return false;
        }
    };
    let (entry, blob) = match item.decode() {
        Ok(pair) => pair,
        Err(err) => {
            warn!(%err, "ignoring invalid CBOR entry from registry watch");
            return false;
        }
    };

    if entry.body.seq == 1
        && let Err(err) = acl.verify_genesis_entry_matches_pin(&entry)
    {
        warn!(%err, "rejecting forged Genesis entry from registry watch");
        return false;
    }

    let (head_seq, head_hash) = acl.head_seq_and_hash().await;
    let expected_next_seq = head_seq.saturating_add(1);

    let has_seq_gap = entry.body.seq > expected_next_seq;
    let has_prev_hash_mismatch = entry.body.seq > head_seq && entry.body.prev_hash != head_hash;

    if has_seq_gap || has_prev_hash_mismatch {
        let reason = if has_seq_gap {
            "SSE entry seq gap detected"
        } else {
            "SSE entry prev_hash mismatch detected"
        };
        let mut synced =
            trigger_catchup_resync(acl, config, http_client, group_hex, authority, reason).await;

        // If the refetch did not already advance past this entry, apply it now if contiguous.
        let post_head = acl.head_seq().await;
        if entry.body.seq > post_head {
            match acl.ingest_log_batch(vec![(entry, blob)]).await {
                Ok((outcomes, Some(ack))) if !outcomes.is_empty() => {
                    synced = true;
                    send_revocation_ack_to_registry(
                        acl,
                        config,
                        http_client,
                        group_hex,
                        authority,
                        &ack,
                    )
                    .await;
                }
                Ok(_) => {
                    synced = true;
                }
                Err(err) => {
                    warn!(%err, "failed applying SSE entry after catch-up resync");
                }
            }
        }
        return synced;
    }

    match acl.ingest_log_batch(vec![(entry, blob)]).await {
        Ok((outcomes, Some(ack))) if !outcomes.is_empty() => {
            send_revocation_ack_to_registry(acl, config, http_client, group_hex, authority, &ack)
                .await;
            true
        }
        Ok(_) => true,
        Err(HostdError::Dag(DagError::InvalidLog(msg))) => {
            warn!(%msg, "SSE entry failed log linkage; triggering catch-up resync");
            trigger_catchup_resync(
                acl,
                config,
                http_client,
                group_hex,
                authority,
                "SSE entry InvalidLog linkage failure",
            )
            .await
        }
        Err(err) => {
            warn!(%err, "failed to apply Layer-0 entry from registry watch");
            false
        }
    }
}
