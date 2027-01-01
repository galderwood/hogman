//! Test-only in-memory mock HTTP registry for `hogman-cli` and `hogman-hostd` test suites.
//!
//! Implements the public V2 wire contract over loopback HTTP (`axum` + `hogman-dag`
//! `AuthorityState` + in-memory maps) with ZERO production bloat and ZERO extra Cargo
//! dependencies. Used by both integration tests (`tests/common/mod.rs`) and `#[cfg(test)]`
//! unit tests (`src/lib.rs`).

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use ciborium::Value;
use futures_util::stream::{self, Stream};
use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array, expect_bytes,
    expect_fixed_bytes,
};
use hogman_dag::pobox::{
    DirectEnvelope, DoorKind, DoorOpenPayload, POBOX_ID_LEN, ShoutEnvelope, compute_door_drop_id,
};
use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, Ed25519PublicKey, Ed25519Signature, EntryHash,
    EquivocationOutcome, GroupId, HOST_SHARES_MAX_BYTES, LogOp, RevocationAck,
    SignedDirectorySnapshot, SignedHostShares, SignedLogEntry, SignupAdmissionVoucher,
    StrictV2Verifier, WrapBlobKey, WrappedGmk,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use url::Url;

const REQUEST_AUTH_DOMAIN: &str = "hogman-registry-auth-v2";
const HEADER_PUBKEY: &str = "x-hogman-pubkey";
const HEADER_TIMESTAMP: &str = "x-hogman-timestamp";
const HEADER_NONCE: &str = "x-hogman-nonce";
const HEADER_SIGNATURE: &str = "x-hogman-signature";
const HEADER_SUBMIT_TOKEN: &str = "x-hogman-submit-token";
const MAX_CLOCK_SKEW_SECS: u64 = 120;
const MAX_INVITE_TTL_SECS: u64 = 7 * 86_400;
const DEFAULT_ENTRIES_PAGE_LIMIT: usize = 200;
const MAX_ENTRIES_PAGE_LIMIT: usize = 500;
const MAX_DIRECTORY_BODY_BYTES: usize = 256 * 1024;
const MAX_HOST_SHARES_HTTP_BODY_BYTES: usize = HOST_SHARES_MAX_BYTES * 2 + 4096;
const WATCH_BROADCAST_CAPACITY: usize = 256;
const RECOVERY_CHALLENGE_DOMAIN: &[u8] = b"hogman-recovery-challenge-v1";
const RECOVERY_CHALLENGE_TTL_SECS: i64 = 60;
const RECOVERY_CHALLENGE_BYTES: usize = 16 + 8 + 32;
const MAX_CONSUMED_RECOVERY_CHALLENGES: usize = 4096;

/// Default relay URL advertised by [`MockRegistry::start`].
pub const DEFAULT_MOCK_RELAY_URL: &str = "https://relay1.hogman.example";

/// Optional fault-injection hooks for testing fail-closed client/daemon behavior.
#[derive(Debug, Default, Clone)]
pub struct MockFaults {
    /// If set, `GET /v2/pens/{group_id}/entries` immediately returns `(status, json_error)`.
    pub entries_status: Option<(StatusCode, String)>,
    /// If set, `GET /v2/pens/{group_id}/entries` returns `200 OK` with this raw JSON body.
    pub entries_raw_body: Option<Vec<u8>>,
    /// If set, `GET /v2/pens/{group_id}/directory` returns `(status, json_error)`.
    pub directory_status: Option<(StatusCode, String)>,
    /// If set, `GET /v2/pens/{group_id}/directory` returns `200 OK` with this raw CBOR body.
    pub directory_raw_body: Option<Vec<u8>>,
    /// If `true`, `POST /v2/pens` requires a structurally valid `admission_voucher` whose
    /// `group_id` matches the submitted Genesis entry (failing closed with `403 Forbidden`).
    pub require_admission_voucher: bool,
    /// If set, `POST /v2/pens` immediately returns `(status, json_error)`.
    pub create_pen_status: Option<(StatusCode, String)>,
    /// If set, `PUT /v2/pens/{group_id}/directory` immediately returns `(status, json_error)`.
    pub put_directory_status: Option<(StatusCode, String)>,
    /// If set, `PUT /v2/pens/{group_id}/host-shares/{host_pubkey}` immediately returns
    /// `(status, json_error)`.
    pub put_host_shares_status: Option<(StatusCode, String)>,
    /// If `true`, `POST /v2/recovery/lookup` omits `recovery_wrap_*` fields (`None`) to simulate
    /// a pre-upgrade compacted pen (`D-134`).
    pub omit_recovery_wrap_on_lookup: bool,
    /// If set, `POST /v2/recovery/lookup` returns this `(owner_epoch, gmk_epoch, wrap_cbor)`
    /// override to simulate stale or tampered lookup wraps (`D-134`).
    pub override_recovery_wrap_on_lookup: Option<(u64, u64, Vec<u8>)>,
    /// If set, `GET /v2/pens/{group_id}/entries` serves a truncated stale log prefix capped at
    /// `seq <= limit` while keeping the real pen head ahead on the server (`D-134`).
    pub stale_head_limit_on_entries: Option<u64>,
    /// If set, overrides selected top-level metadata fields (`head_seq`, `owner_epoch`, `frozen`)
    /// in `GET /v2/pens/{group_id}/entries` JSON responses without changing the signed entries
    /// (simulates a lying registry disagreeing with the verified authority log head, `D-134`).
    pub entries_meta_override: Option<EntriesMetaOverride>,
    /// If `true`, `POST /v2/pens/{group_id}/entries` rejects `LogOp::IssueCertGrant` entries with
    /// `expires_at_unix >= CERT_GRANT_NO_EXPIRY_UNIX` with `400 Bad Request` (simulates a
    /// pre-D-135 registry enforcing a 90-day TTL cap, `D-137`).
    pub reject_sentinel_cert_grants: bool,
}

/// Optional top-level metadata field overrides injected into `GET /v2/pens/{group_id}/entries`
/// responses to test fail-closed head-vs-metadata verification (`D-134`).
#[derive(Debug, Clone, Default)]
pub struct EntriesMetaOverride {
    pub head_seq: Option<u64>,
    pub owner_epoch: Option<u64>,
    pub frozen: Option<bool>,
}

#[derive(Debug, Clone)]
struct MockStoredEntry {
    seq: u64,
    owner_epoch: u64,
    entry_hash: EntryHash,
    is_spine: bool,
    cbor_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
struct WireStoredEntry {
    seq: u64,
    owner_epoch: u64,
    entry_hash: String,
    is_spine: bool,
    entry_cbor_hex: String,
}

#[derive(Debug, Clone, Serialize)]
struct WatchEvent {
    group_id: String,
    seq: u64,
    owner_epoch: u64,
    entry_hash: String,
    entry_cbor_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_blob_cbor_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DirectoryUpdateEvent {
    group_id: String,
    owner_epoch: u64,
    gmk_epoch: u64,
    dir_seq: u64,
}

#[derive(Debug, Clone, Serialize)]
struct HostSharesUpdateEvent {
    host_pubkey: String,
    gmk_epoch: u64,
    shares_seq: u64,
}

#[derive(Debug, Clone, Serialize)]
struct StoredHostShares {
    host_pubkey: String,
    gmk_epoch: u64,
    shares_seq: u64,
    signed_host_shares_cbor_hex: String,
}

#[derive(Debug, Clone, Serialize)]
struct HostSharesListResponse {
    group_id: String,
    gmk_epoch: u64,
    hosts: Vec<StoredHostShares>,
}

type MockDirectQueueEntry = ([u8; POBOX_ID_LEN], Vec<u8>);

struct MockPen {
    state: AuthorityState,
    /// Complete history of non-rolled-back entries by `seq` (for `RotateOwner` restoration).
    all_entries: BTreeMap<u64, MockStoredEntry>,
    /// Active (non-compacted, non-rolled-back) entries returned by `GET /entries`.
    active_entries: BTreeMap<u64, MockStoredEntry>,
    wraps: HashMap<WrapBlobKey, Vec<u8>>,
    /// Latest `(owner_epoch, gmk_epoch, recovery_wrap_cbor)` persisted across every GMK-rotating
    /// op (`Genesis`, `RevokeDevice`, `Relink`, `RotateOwner`, `RotateRecoveryKey`) (`D-134`).
    latest_recovery_wrap: Option<(u64, u64, Vec<u8>)>,
    checkpoints: HashMap<EntryHash, Vec<u8>>,
    /// `(owner_epoch, gmk_epoch, dir_seq, raw_cbor)`
    directory: Option<(u64, u64, u64, Vec<u8>)>,
    /// `host_pubkey -> (gmk_epoch, shares_seq, canonical_cbor)`
    host_shares: HashMap<Ed25519PublicKey, (u64, u64, Vec<u8>)>,
    /// Total `PUT /v2/pens/{group_id}/host-shares/{host_pubkey}` requests received for this pen
    /// (counted before fault/auth rejection so tests can assert exact attempt counts).
    put_host_shares_attempts: usize,
    revocation_acks: HashMap<Ed25519PublicKey, (i64, Vec<u8>)>,
    admission_voucher: Option<SignupAdmissionVoucher>,
    plan_tier: String,
    delete_at_unix: Option<i64>,
    watch_tx: broadcast::Sender<WatchEvent>,
    dir_watch_tx: watch::Sender<Option<DirectoryUpdateEvent>>,
    host_shares_watch_tx: watch::Sender<Option<HostSharesUpdateEvent>>,
    watch_auth_tx: watch::Sender<u64>,
    sse_drop_tx: watch::Sender<u64>,
    sse_connect_count: usize,
    /// `recipient_device_pubkey_hex -> Vec<(msg_id, raw_direct_envelope_cbor)>`
    pobox_direct: BTreeMap<String, Vec<MockDirectQueueEntry>>,
    /// `Vec<(seq, raw_shout_envelope_cbor)>`
    pobox_shouts: Vec<(u64, Vec<u8>)>,
    next_shout_seq: u64,
}

struct MockPoboxDoor {
    group_id: GroupId,
    opener_pubkey: Ed25519PublicKey,
    max_drops: u8,
    payload_cbor: Vec<u8>,
    drops: Vec<Vec<u8>>,
}

struct MockStoreInner {
    fleet_relay_urls: Vec<String>,
    pens: HashMap<GroupId, MockPen>,
    pobox_doors: HashMap<String, MockPoboxDoor>,
    active_subscription_pens: HashSet<GroupId>,
    faults: MockFaults,
    recovery_challenge_hmac_key: [u8; 32],
    consumed_recovery_challenges: HashMap<Vec<u8>, i64>,
}

#[derive(Clone)]
struct AppState {
    inner: Arc<Mutex<MockStoreInner>>,
}

/// Running loopback mock HTTP registry backed purely by in-memory `AuthorityState` + maps.
pub struct MockRegistry {
    public_url: Url,
    inner: Arc<Mutex<MockStoreInner>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for MockRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockRegistry")
            .field("public_url", &self.public_url)
            .finish()
    }
}

impl MockRegistry {
    /// Starts a loopback mock registry advertising [`DEFAULT_MOCK_RELAY_URL`].
    pub async fn start() -> Self {
        Self::start_with_relays(vec![DEFAULT_MOCK_RELAY_URL.to_owned()]).await
    }

    /// Starts a loopback mock registry advertising the given `fleet_relay_urls`
    /// (pass `Vec::new()` for direct-only loopback tests without a relay).
    pub async fn start_with_relays(fleet_relay_urls: Vec<String>) -> Self {
        let mut recovery_challenge_hmac_key = [0u8; 32];
        SystemRandom::new()
            .fill(&mut recovery_challenge_hmac_key)
            .expect("generate ephemeral mock recovery HMAC key");
        let inner = Arc::new(Mutex::new(MockStoreInner {
            fleet_relay_urls,
            pens: HashMap::new(),
            pobox_doors: HashMap::new(),
            active_subscription_pens: HashSet::new(),
            faults: MockFaults::default(),
            recovery_challenge_hmac_key,
            consumed_recovery_challenges: HashMap::new(),
        }));
        let state = AppState {
            inner: Arc::clone(&inner),
        };
        let app = build_router(state);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback mock registry");
        let addr = listener.local_addr().expect("mock registry local_addr");
        let public_url = Url::parse(&format!("http://{addr}")).expect("mock registry url");

        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { cancel_srv.cancelled().await })
                .await;
        });

        Self {
            public_url,
            inner,
            cancel,
            task,
        }
    }

    /// Returns the base loopback HTTP URL (`http://127.0.0.1:<port>/`).
    pub fn public_url(&self) -> &Url {
        &self.public_url
    }

    /// Returns the base URL string without trailing slash (convenient for CLI `--registry`).
    pub fn url_str(&self) -> String {
        self.public_url.as_str().trim_end_matches('/').to_owned()
    }

    /// Updates fault-injection hooks atomically.
    pub fn set_faults(&self, faults: MockFaults) {
        self.inner.lock().unwrap().faults = faults;
    }

    /// Requires a structurally valid matching `admission_voucher` on `POST /v2/pens`.
    pub fn set_require_admission_voucher(&self, required: bool) {
        self.inner.lock().unwrap().faults.require_admission_voucher = required;
    }

    /// Injects (or clears) an HTTP error fault on `POST /v2/pens`.
    pub fn set_create_pen_status(&self, fault: Option<(StatusCode, String)>) {
        self.inner.lock().unwrap().faults.create_pen_status = fault;
    }

    /// Injects (or clears) an HTTP error fault on `PUT /v2/pens/{group_id}/directory`.
    pub fn set_put_directory_status(&self, fault: Option<(StatusCode, String)>) {
        self.inner.lock().unwrap().faults.put_directory_status = fault;
    }

    /// Injects (or clears) an HTTP error fault on `PUT /v2/pens/{group_id}/host-shares/{host_pubkey}`.
    pub fn set_put_host_shares_status(&self, fault: Option<(StatusCode, String)>) {
        self.inner.lock().unwrap().faults.put_host_shares_status = fault;
    }

    /// Simulates a pre-upgrade pen omitting `recovery_wrap_*` on `POST /v2/recovery/lookup`.
    pub fn set_omit_recovery_wrap_on_lookup(&self, omit: bool) {
        self.inner
            .lock()
            .unwrap()
            .faults
            .omit_recovery_wrap_on_lookup = omit;
    }

    /// Overrides `(owner_epoch, gmk_epoch, wrap_cbor)` returned by `POST /v2/recovery/lookup`.
    pub fn set_override_recovery_wrap_on_lookup(&self, wrap: Option<(u64, u64, Vec<u8>)>) {
        self.inner
            .lock()
            .unwrap()
            .faults
            .override_recovery_wrap_on_lookup = wrap;
    }

    /// Caps `GET /v2/pens/{group_id}/entries` to a stale prefix `seq <= limit` while leaving the
    /// real pen head ahead on the server.
    pub fn set_stale_head_limit_on_entries(&self, limit: Option<u64>) {
        self.inner
            .lock()
            .unwrap()
            .faults
            .stale_head_limit_on_entries = limit;
    }

    /// Simulates a pre-D-135 registry rejecting sentinel `IssueCertGrant` entries
    /// (`expires_at_unix >= CERT_GRANT_NO_EXPIRY_UNIX`) with HTTP `400 Bad Request`.
    pub fn set_reject_sentinel_cert_grants(&self, reject: bool) {
        self.inner
            .lock()
            .unwrap()
            .faults
            .reject_sentinel_cert_grants = reject;
    }

    /// Overrides selected top-level metadata fields (`head_seq`, `owner_epoch`, `frozen`) in
    /// `GET /v2/pens/{group_id}/entries` JSON responses without modifying the signed entries.
    pub fn set_entries_meta_override(&self, ov: Option<EntriesMetaOverride>) {
        self.inner.lock().unwrap().faults.entries_meta_override = ov;
    }

    /// Marks (or unmarks) `group_id` as having an active Stripe subscription blocking `DeletePen`.
    pub fn set_pen_active_subscription(&self, group_id: GroupId, active: bool) {
        let mut guard = self.inner.lock().unwrap();
        if active {
            guard.active_subscription_pens.insert(group_id);
        } else {
            guard.active_subscription_pens.remove(&group_id);
        }
    }

    /// Overrides the `plan_tier` reported by `GET /v2/pens/{group_id}/entries`.
    pub fn set_pen_plan_tier(&self, group_id: GroupId, tier: impl Into<String>) {
        if let Some(pen) = self.inner.lock().unwrap().pens.get_mut(&group_id) {
            pen.plan_tier = tier.into();
        }
    }

    /// Overrides the `delete_at_unix` deadline reported for a pending-delete pen.
    pub fn set_pen_delete_at_unix(&self, group_id: GroupId, delete_at_unix: Option<i64>) {
        if let Some(pen) = self.inner.lock().unwrap().pens.get_mut(&group_id) {
            pen.delete_at_unix = delete_at_unix;
        }
    }

    /// Returns the `SignupAdmissionVoucher` captured on `POST /v2/pens` for `group_id`, if any.
    pub fn pen_admission_voucher(&self, group_id: GroupId) -> Option<SignupAdmissionVoucher> {
        self.inner
            .lock()
            .unwrap()
            .pens
            .get(&group_id)
            .and_then(|p| p.admission_voucher.clone())
    }

    /// Returns the number of active log entries stored for `group_id`.
    pub fn count_active_entries(&self, group_id: GroupId) -> usize {
        self.inner
            .lock()
            .unwrap()
            .pens
            .get(&group_id)
            .map_or(0, |p| p.active_entries.len())
    }

    /// Clones the verified in-memory [`AuthorityState`] for `group_id`.
    pub fn authority_state(&self, group_id: GroupId) -> Option<AuthorityState> {
        self.inner
            .lock()
            .unwrap()
            .pens
            .get(&group_id)
            .map(|p| p.state.clone())
    }

    /// Returns the latest stored `SignedDirectorySnapshot` CBOR bytes if active & unfrozen.
    pub fn get_directory_snapshot(&self, group_id: &GroupId) -> Option<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        let pen = guard.pens.get(group_id)?;
        if pen.state.is_frozen() || pen.state.is_pending_delete() {
            return None;
        }
        let (oe, ge, _, bytes) = pen.directory.as_ref()?;
        if *oe == pen.state.owner_epoch() && *ge == pen.state.gmk_epoch() {
            Some(bytes.clone())
        } else {
            None
        }
    }

    /// Test-only rogue-registry fault injection: overwrites (or clears) the stored
    /// `SignedDirectorySnapshot` for `group_id` bypassing monotonic `dir_seq` checks.
    #[allow(dead_code)]
    pub fn force_directory_snapshot(
        &self,
        group_id: &GroupId,
        snapshot: Option<(u64, u64, u64, Vec<u8>)>,
    ) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(pen) = guard.pens.get_mut(group_id) {
            pen.directory = snapshot;
        }
    }

    /// Returns a stored `WrappedGmk` CBOR blob by [`WrapBlobKey`].
    pub fn get_wrap_blob(&self, key: WrapBlobKey) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .pens
            .get(&key.group_id)
            .and_then(|p| p.wraps.get(&key).cloned())
    }

    /// Builds a JSON wire snapshot matching `GET /v2/pens/{group_id}/entries?since_seq=...`.
    pub fn entries_snapshot_json(
        &self,
        group_id: GroupId,
        since_seq: u64,
    ) -> Option<serde_json::Value> {
        let guard = self.inner.lock().unwrap();
        let pen = guard.pens.get(&group_id)?;
        Some(build_entries_page_json(
            group_id,
            pen,
            &guard.fleet_relay_urls,
            since_seq,
            DEFAULT_ENTRIES_PAGE_LIMIT,
        ))
    }

    /// Returns the number of stored `SignedHostShares` blobs currently held for `group_id`.
    pub fn count_host_shares(&self, group_id: GroupId) -> usize {
        self.inner
            .lock()
            .unwrap()
            .pens
            .get(&group_id)
            .map_or(0, |p| p.host_shares.len())
    }

    /// Returns total `PUT /v2/pens/{group_id}/host-shares/*` attempts received for `group_id`.
    pub fn put_host_shares_attempts(&self, group_id: GroupId) -> usize {
        self.inner
            .lock()
            .unwrap()
            .pens
            .get(&group_id)
            .map_or(0, |p| p.put_host_shares_attempts)
    }

    /// Forces all currently open SSE `/watch` connections on `group_id` to terminate cleanly
    /// (so clients experience an SSE disconnect + reconnect cycle).
    pub fn drop_sse_watchers(&self, group_id: GroupId) {
        let guard = self.inner.lock().unwrap();
        if let Some(pen) = guard.pens.get(&group_id) {
            pen.sse_drop_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    /// Returns total number of authorized SSE `/watch` connections accepted for `group_id`.
    pub fn sse_connect_count(&self, group_id: GroupId) -> usize {
        let guard = self.inner.lock().unwrap();
        guard
            .pens
            .get(&group_id)
            .map(|p| p.sse_connect_count)
            .unwrap_or(0)
    }

    /// Shuts down the loopback mock registry server cleanly.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/v2/recovery/challenge", post(handle_recovery_challenge))
        .route("/v2/recovery/lookup", post(handle_recovery_lookup))
        .route("/v2/pens", post(handle_create_pen))
        .route(
            "/v2/pens/{group_id}/entries",
            post(handle_append_entry).get(handle_get_entries),
        )
        .route(
            "/v2/pens/{group_id}/equivocation",
            post(handle_submit_equivocation),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pubkey}",
            get(handle_get_wrap),
        )
        .route(
            "/v2/pens/{group_id}/checkpoints/{blob_hash}",
            get(handle_get_checkpoint),
        )
        .route(
            "/v2/pens/{group_id}/directory",
            put(handle_put_directory).get(handle_get_directory),
        )
        .route(
            "/v2/pens/{group_id}/hosts/shares",
            get(handle_get_host_shares),
        )
        .route(
            "/v2/pens/{group_id}/hosts/{host_pubkey}/shares",
            put(handle_put_host_shares),
        )
        .route(
            "/v2/pens/{group_id}/revocation-ack",
            put(handle_put_revocation_ack).post(handle_put_revocation_ack),
        )
        .route(
            "/v2/pens/{group_id}/revocation-acks",
            get(handle_list_revocation_acks).post(handle_put_revocation_ack),
        )
        .route(
            "/v2/pens/{group_id}/pobox/doors",
            post(handle_pobox_open_door),
        )
        .route("/v2/pobox/doors/{door_id}", get(handle_pobox_get_door))
        .route(
            "/v2/pobox/doors/{door_id}/drops",
            post(handle_pobox_post_door_drop),
        )
        .route(
            "/v2/pens/{group_id}/pobox/doors/{door_id}/drops",
            get(handle_pobox_get_door_drops),
        )
        .route(
            "/v2/pens/{group_id}/pobox/doors/{door_id}/drops/ack",
            post(handle_pobox_ack_door_drops),
        )
        .route(
            "/v2/pens/{group_id}/pobox/doors/{door_id}",
            delete(handle_pobox_close_door),
        )
        .route(
            "/v2/pens/{group_id}/pobox/direct",
            post(handle_pobox_send_direct).get(handle_pobox_list_direct),
        )
        .route(
            "/v2/pens/{group_id}/pobox/direct/ack",
            post(handle_pobox_ack_direct),
        )
        .route(
            "/v2/pens/{group_id}/pobox/shouts",
            post(handle_pobox_send_shout).get(handle_pobox_list_shouts),
        )
        .route("/v2/pens/{group_id}/watch", get(handle_watch_sse))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Wire DTOs & Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct WrapUpload {
    owner_epoch: u64,
    gmk_epoch: u64,
    device_pubkey_hex: String,
    wrapped_gmk_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePenRequest {
    entry_cbor_hex: String,
    #[serde(default)]
    wraps: Vec<WrapUpload>,
    #[serde(default)]
    admission_voucher: Option<SignupAdmissionVoucher>,
}

#[derive(Debug, Deserialize)]
struct AppendEntryRequest {
    entry_cbor_hex: String,
    #[serde(default)]
    checkpoint_blob_cbor_hex: Option<String>,
    #[serde(default)]
    wraps: Vec<WrapUpload>,
}

#[derive(Debug, Deserialize)]
struct SubmitEquivocationRequest {
    entry_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
struct EntriesQuery {
    #[serde(default)]
    since_seq: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SinceSeqQuery {
    #[serde(default)]
    since_seq: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct JsonRevocationAckBody {
    ack_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutHostSharesRequest {
    signed_host_shares_cbor_hex: String,
}

#[derive(Debug, Clone, Copy)]
struct CallerRole {
    is_owner: bool,
    is_recovery: bool,
    is_active_device: bool,
    is_active_host: bool,
    is_frozen: bool,
}

impl CallerRole {
    fn inspect(state: &AuthorityState, caller: &Ed25519PublicKey) -> Self {
        Self {
            is_owner: state.pk_owner() == *caller,
            is_recovery: state.pk_recovery() == *caller,
            is_active_device: state.active_devices().contains_key(caller),
            is_active_host: state.is_host_active(caller),
            is_frozen: state.is_frozen(),
        }
    }

    const fn can_read_pen(self) -> bool {
        if self.is_frozen {
            self.is_recovery
        } else {
            self.is_owner || self.is_recovery || self.is_active_device
        }
    }

    const fn can_submit_standard(self) -> bool {
        self.is_owner || self.is_active_device
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn json_resp<T: Serialize>(status: StatusCode, val: T) -> Response {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

fn cbor_resp(status: StatusCode, bytes: Vec<u8>) -> Response {
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/cbor"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response()
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    json_resp(status, serde_json::json!({ "error": msg.into() }))
}

fn decode_hex_fixed<const N: usize>(s: &str, field: &str) -> Result<[u8; N], Response> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            format!("invalid lowercase hex for {field}"),
        ));
    }
    let raw = hex::decode(s)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid {field}: {e}")))?;
    raw.try_into().map_err(|_| {
        err_resp(
            StatusCode::BAD_REQUEST,
            format!("invalid length for {field}"),
        )
    })
}

fn normalize_authority(raw: &str) -> Result<String, Response> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "missing Host header"));
    }
    if lower.starts_with('[') {
        let Some(end) = lower.find(']') else {
            return Err(err_resp(StatusCode::UNAUTHORIZED, "invalid IPv6 Host"));
        };
        if lower[1..end].parse::<Ipv6Addr>().is_err() {
            return Err(err_resp(StatusCode::UNAUTHORIZED, "invalid IPv6 Host"));
        }
        let host = &lower[..=end];
        let rest = &lower[end + 1..];
        return Ok(match rest.strip_prefix(':') {
            Some("80" | "443") | None => host.to_owned(),
            Some(port) => format!("{host}:{port}"),
        });
    }
    let mut parts = lower.split(':');
    let host = parts.next().unwrap_or("");
    let port = parts.next();
    if parts.next().is_some() || host.is_empty() {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "invalid Host header"));
    }
    Ok(match port {
        Some("80" | "443") | None => host.to_owned(),
        Some(p) => format!("{host}:{p}"),
    })
}

fn verify_request_auth(
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
) -> Result<Ed25519PublicKey, Response> {
    let raw_auth = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "missing Host header"))?;
    let authority = normalize_authority(raw_auth)?;

    let header_str = |name: &str| -> Result<&str, Response> {
        headers
            .get(name)
            .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, format!("missing header {name}")))?
            .to_str()
            .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, format!("invalid UTF-8 in {name}")))
    };

    let pk_hex = header_str(HEADER_PUBKEY)?;
    let ts_str = header_str(HEADER_TIMESTAMP)?;
    let nonce_hex = header_str(HEADER_NONCE)?;
    let sig_hex = header_str(HEADER_SIGNATURE)?;

    let pk_bytes = decode_hex_fixed::<32>(pk_hex, HEADER_PUBKEY)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid x-hogman-pubkey"))?;
    let sig_bytes = decode_hex_fixed::<64>(sig_hex, HEADER_SIGNATURE)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid x-hogman-signature"))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid x-hogman-timestamp"))?;
    if unix_now_secs().abs_diff(ts) > MAX_CLOCK_SKEW_SECS {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "request timestamp outside allowed clock skew",
        ));
    }

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    let body_hash_hex = hex::encode(blake3::hash(body).as_bytes());
    let msg = format!(
        "{REQUEST_AUTH_DOMAIN}\n{authority}\n{}\n{path_and_query}\n{ts}\n{nonce_hex}\n{body_hash_hex}\n",
        method.as_str()
    );
    let pubkey = Ed25519PublicKey(pk_bytes);
    let sig = Ed25519Signature(sig_bytes);
    pubkey
        .verify_strict(msg.as_bytes(), &sig)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid request proof signature"))?;
    Ok(pubkey)
}

fn extract_cbor_or_json<T, F>(headers: &HeaderMap, body: &[u8], f: F) -> Result<Vec<u8>, Response>
where
    T: for<'de> Deserialize<'de>,
    F: FnOnce(T) -> String,
{
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
    if is_json {
        let parsed: T = serde_json::from_slice(body)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
        hex::decode(f(parsed))
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid CBOR hex: {e}")))
    } else {
        Ok(body.to_vec())
    }
}

fn relay_fields(fleet: &[String]) -> (String, Vec<String>) {
    match fleet.first() {
        Some(pinned) => (pinned.clone(), vec![pinned.clone()]),
        None => (String::new(), Vec::new()),
    }
}

fn commit_response_json(
    state: &AuthorityState,
    entry_hash: EntryHash,
    fleet: &[String],
) -> serde_json::Value {
    let (pinned_relay_url, allowed_relay_urls) = relay_fields(fleet);
    serde_json::json!({
        "group_id": state.group_id().to_hex(),
        "seq": state.head_seq(),
        "owner_epoch": state.owner_epoch(),
        "recovery_epoch": state.recovery_epoch(),
        "gmk_epoch": state.gmk_epoch(),
        "entry_hash": entry_hash.to_hex(),
        "plan_tier": "free",
        "pinned_relay_url": pinned_relay_url,
        "allowed_relay_urls": allowed_relay_urls,
    })
}

fn build_entries_page_json(
    group_id: GroupId,
    pen: &MockPen,
    fleet: &[String],
    since_seq: u64,
    limit: usize,
) -> serde_json::Value {
    let matching: Vec<&MockStoredEntry> = pen
        .active_entries
        .range((since_seq.saturating_add(1))..)
        .map(|(_, e)| e)
        .collect();
    let has_more = matching.len() > limit;
    let slice = &matching[..matching.len().min(limit)];
    let wire_entries: Vec<WireStoredEntry> = slice
        .iter()
        .map(|e| WireStoredEntry {
            seq: e.seq,
            owner_epoch: e.owner_epoch,
            entry_hash: e.entry_hash.to_hex(),
            is_spine: e.is_spine,
            entry_cbor_hex: hex::encode(&e.cbor_bytes),
        })
        .collect();
    let next_since_seq = slice.last().map_or(since_seq, |e| e.seq);
    let (pinned_relay_url, allowed_relay_urls) = relay_fields(fleet);
    serde_json::json!({
        "group_id": group_id.to_hex(),
        "head_seq": pen.state.head_seq(),
        "head_hash": pen.state.head_hash().to_hex(),
        "owner_epoch": pen.state.owner_epoch(),
        "recovery_epoch": pen.state.recovery_epoch(),
        "gmk_epoch": pen.state.gmk_epoch(),
        "frozen": pen.state.is_frozen(),
        "delete_at_unix": pen.delete_at_unix,
        "plan_tier": pen.plan_tier,
        "pinned_relay_url": pinned_relay_url,
        "allowed_relay_urls": allowed_relay_urls,
        "entries": wire_entries,
        "has_more": has_more,
        "next_since_seq": next_since_seq,
    })
}

fn validate_wraps(
    group_id: GroupId,
    uploads: &[WrapUpload],
) -> Result<Vec<(WrapBlobKey, Vec<u8>)>, Response> {
    let mut out = Vec::with_capacity(uploads.len());
    for u in uploads {
        let pk = Ed25519PublicKey(decode_hex_fixed::<32>(
            &u.device_pubkey_hex,
            "device_pubkey_hex",
        )?);
        let raw = hex::decode(&u.wrapped_gmk_cbor_hex).map_err(|e| {
            err_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid wrapped_gmk_cbor_hex: {e}"),
            )
        })?;
        let _ = WrappedGmk::from_canonical_cbor(&raw)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid WrappedGmk: {e}")))?;
        out.push((
            WrapBlobKey::new(group_id, u.owner_epoch, u.gmk_epoch, pk),
            raw,
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// HTTP Handlers
// ---------------------------------------------------------------------------

async fn handle_healthz() -> Response {
    json_resp(StatusCode::OK, serde_json::json!({ "ok": true }))
}

async fn handle_create_pen(
    State(st): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_request_auth(&headers, &Method::POST, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req: CreatePenRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    let entry_cbor = match hex::decode(&req.entry_cbor_hex) {
        Ok(b) => b,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid entry_cbor_hex: {e}"),
            );
        }
    };
    let entry = match SignedLogEntry::from_canonical_cbor(&entry_cbor) {
        Ok(e) => e,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let (initial_dev_pk, initial_wrap_cbor, genesis_recovery_wrap_cbor) = match &entry.body.op {
        LogOp::Genesis(g) if g.pk_owner == caller && entry.body.author == caller => {
            let wrap_cbor = match g.initial_device_wrap.to_canonical_cbor() {
                Ok(b) => b,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
            };
            let rec_wrap_cbor = match g.recovery_wrap.to_canonical_cbor() {
                Ok(b) => b,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
            };
            (g.initial_device_pubkey, wrap_cbor, rec_wrap_cbor)
        }
        LogOp::Genesis(_) => {
            return err_resp(
                StatusCode::FORBIDDEN,
                "Genesis must be submitted by authenticated pk_owner",
            );
        }
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "POST /v2/pens requires a Genesis entry",
            );
        }
    };

    let state = match AuthorityState::from_genesis_with_verifier(entry.clone(), &StrictV2Verifier) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let group_id = state.group_id();
    let entry_hash = state.head_hash();
    let extra_wraps = match validate_wraps(group_id, &req.wraps) {
        Ok(w) => w,
        Err(r) => return r,
    };

    let mut guard = st.inner.lock().unwrap();
    if let Some((status, ref msg)) = guard.faults.create_pen_status {
        return err_resp(status, msg.clone());
    }
    if let Some(ref voucher) = req.admission_voucher {
        if let Err(err) = voucher.validate() {
            return err_resp(
                StatusCode::FORBIDDEN,
                format!("invalid admission_voucher: {err}"),
            );
        }
        if voucher.group_id != group_id.to_hex() {
            return err_resp(
                StatusCode::FORBIDDEN,
                "admission voucher group_id does not match Genesis group_id",
            );
        }
    } else if guard.faults.require_admission_voucher {
        return err_resp(
            StatusCode::FORBIDDEN,
            "signed signup admission voucher is required",
        );
    }
    let plan_tier = match req.admission_voucher.as_ref().map(|v| v.tier.as_str()) {
        Some("paid" | "work") => "paid".to_owned(),
        _ => "free".to_owned(),
    };
    if guard.pens.contains_key(&group_id) {
        return err_resp(StatusCode::CONFLICT, "pen already exists");
    }

    let mut wraps = HashMap::new();
    wraps.insert(
        WrapBlobKey::new(group_id, 1, 1, initial_dev_pk),
        initial_wrap_cbor,
    );
    for (k, v) in extra_wraps {
        wraps.insert(k, v);
    }

    let stored = MockStoredEntry {
        seq: 1,
        owner_epoch: 1,
        entry_hash,
        is_spine: true,
        cbor_bytes: entry_cbor,
    };
    let mut all_entries = BTreeMap::new();
    all_entries.insert(1, stored.clone());
    let mut active_entries = BTreeMap::new();
    active_entries.insert(1, stored);

    let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
    let (dir_watch_tx, _) = watch::channel(None);
    let (host_shares_watch_tx, _) = watch::channel(None);
    let (watch_auth_tx, _) = watch::channel(0u64);
    let (sse_drop_tx, _) = watch::channel(0u64);

    let mut resp_json = commit_response_json(&state, entry_hash, &guard.fleet_relay_urls);
    resp_json["plan_tier"] = serde_json::json!(plan_tier);
    guard.pens.insert(
        group_id,
        MockPen {
            state,
            all_entries,
            active_entries,
            wraps,
            latest_recovery_wrap: Some((1, 1, genesis_recovery_wrap_cbor)),
            checkpoints: HashMap::new(),
            directory: None,
            host_shares: HashMap::new(),
            put_host_shares_attempts: 0,
            revocation_acks: HashMap::new(),
            admission_voucher: req.admission_voucher,
            plan_tier,
            delete_at_unix: None,
            watch_tx,
            dir_watch_tx,
            host_shares_watch_tx,
            watch_auth_tx,
            sse_drop_tx,
            sse_connect_count: 0,
            pobox_direct: BTreeMap::new(),
            pobox_shouts: Vec::new(),
            next_shout_seq: 0,
        },
    );
    json_resp(StatusCode::CREATED, resp_json)
}

async fn handle_append_entry(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::POST, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req: AppendEntryRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    let entry_cbor = match hex::decode(&req.entry_cbor_hex) {
        Ok(b) => b,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid entry_cbor_hex: {e}"),
            );
        }
    };
    let entry = match SignedLogEntry::from_canonical_cbor(&entry_cbor) {
        Ok(e) => e,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if entry.body.author != caller {
        return err_resp(
            StatusCode::FORBIDDEN,
            "entry author must match authenticated caller",
        );
    }
    let cp_blob = match &req.checkpoint_blob_cbor_hex {
        Some(h) => {
            let raw = match hex::decode(h) {
                Ok(b) => b,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        format!("invalid checkpoint_blob_cbor_hex: {e}"),
                    );
                }
            };
            match CheckpointBlob::from_canonical_cbor(&raw) {
                Ok(b) => Some((b, raw)),
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        None => None,
    };
    let extra_wraps = match validate_wraps(group_id, &req.wraps) {
        Ok(w) => w,
        Err(r) => return r,
    };

    let mut guard = st.inner.lock().unwrap();
    if guard.faults.reject_sentinel_cert_grants
        && matches!(
            entry.body.op,
            LogOp::IssueCertGrant(ref op)
                if op.expires_at_unix >= hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX
        )
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "cert grant expires_at_unix exceeds legacy 90-day registry cap",
        );
    }
    let fleet = guard.fleet_relay_urls.clone();
    let has_active_sub = guard.active_subscription_pens.contains(&group_id);
    let Some(pen) = guard.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };

    let role = CallerRole::inspect(&pen.state, &caller);
    let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
    let is_cancel_delete = matches!(entry.body.op, LogOp::CancelDelete(_));
    let is_delete_pen = matches!(entry.body.op, LogOp::DeletePen(_));

    if is_rotate_owner {
        if !role.is_recovery {
            return err_resp(
                StatusCode::FORBIDDEN,
                "RotateOwner requires authenticated pk_recovery",
            );
        }
    } else if is_cancel_delete {
        if !(role.is_owner || role.is_recovery) {
            return err_resp(
                StatusCode::FORBIDDEN,
                "CancelDelete requires authenticated pk_owner or pk_recovery",
            );
        }
        if role.is_frozen {
            return err_resp(StatusCode::LOCKED, "pen is frozen pending RotateOwner");
        }
        if let Some(delete_at) = pen.delete_at_unix
            && unix_now_secs() >= delete_at
        {
            return err_resp(
                StatusCode::CONFLICT,
                "pen deletion grace window has expired; CancelDelete is no longer accepted",
            );
        }
    } else {
        if !role.can_submit_standard() {
            return err_resp(
                StatusCode::FORBIDDEN,
                "caller is not an active device or pk_owner",
            );
        }
        if role.is_frozen {
            return err_resp(StatusCode::LOCKED, "pen is frozen pending RotateOwner");
        }
        if pen.state.is_pending_delete() {
            return err_resp(
                StatusCode::CONFLICT,
                "pen is pending deletion; only CancelDelete or RotateOwner is allowed",
            );
        }
        if is_delete_pen && has_active_sub {
            return json_resp(
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": "active_subscription",
                    "message": "cannot delete a paid pen while its Stripe subscription is active; cancel the subscription first",
                }),
            );
        }
    }

    if !is_rotate_owner {
        let expected_seq = pen.state.head_seq() + 1;
        if entry.body.seq != expected_seq || entry.body.prev_hash != pen.state.head_hash() {
            if entry.body.owner_epoch == pen.state.owner_epoch()
                && entry.body.seq <= pen.state.head_seq()
                && entry.body.author == pen.state.pk_owner()
            {
                let mut eq_staged = pen.state.clone();
                if let Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) =
                    eq_staged.observe_conflicting_entry_with_verifier(&entry, &StrictV2Verifier)
                {
                    pen.state = eq_staged;
                    pen.directory = None;
                    pen.host_shares.clear();
                    let cur = *pen.watch_auth_tx.borrow();
                    let _ = pen.watch_auth_tx.send(cur.saturating_add(1));
                    return json_resp(
                        StatusCode::CONFLICT,
                        serde_json::json!({
                            "error": "equivocation detected; pen frozen pending RotateOwner",
                            "frozen": true,
                            "owner_epoch": owner_epoch,
                            "equiv_seq": seq,
                        }),
                    );
                }
            }
            return json_resp(
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": "sequence conflict",
                    "expected_seq": expected_seq,
                    "got_seq": entry.body.seq,
                    "head_seq": pen.state.head_seq(),
                    "head_hash": pen.state.head_hash().to_hex(),
                    "owner_epoch": pen.state.owner_epoch(),
                }),
            );
        }
    }

    let prev_owner_epoch = pen.state.owner_epoch();
    let prev_gmk_epoch = pen.state.gmk_epoch();
    let prev_active_len = pen.state.active_devices().len();
    let prev_pending_delete = pen.state.is_pending_delete();
    let is_spine = entry.body.op.is_spine_op();
    let is_gmk_rotate = entry.body.op.is_gmk_rotate_op();

    let mut staged = pen.state.clone();
    let entry_hash = match staged.apply_entry_with_verifier(
        entry.clone(),
        cp_blob.as_ref().map(|(b, _)| b.clone()),
        &StrictV2Verifier,
    ) {
        Ok(h) => h,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let new_seq = staged.head_seq();
    let new_owner_epoch = staged.owner_epoch();
    let new_gmk_epoch = staged.gmk_epoch();

    // Update entries maps according to op semantics (EmitCheckpoint immediate compaction).
    let stored = MockStoredEntry {
        seq: new_seq,
        owner_epoch: new_owner_epoch,
        entry_hash,
        is_spine,
        cbor_bytes: entry_cbor.clone(),
    };

    if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
        pen.active_entries
            .retain(|&seq, e| e.is_spine || seq >= new_seq);
        if let Some((ref blob, ref raw)) = cp_blob
            && let Ok(bh) = blob.blob_hash()
        {
            pen.checkpoints.insert(bh, raw.clone());
        }
    }

    pen.all_entries.insert(new_seq, stored.clone());
    pen.active_entries.insert(new_seq, stored);

    // Extract inline wrap on AddDevice + store all uploaded wraps.
    if let LogOp::AddDevice(ref add) = entry.body.op
        && let Ok(wrap_bytes) = add.device_wrap.to_canonical_cbor()
    {
        let key = staged.wrap_blob_key_for(add.device_pubkey);
        pen.wraps.insert(key, wrap_bytes);
    }
    for (k, v) in extra_wraps {
        pen.wraps.insert(k, v);
    }
    if let Some((rec_gmk_epoch, _, recovery_wrap)) = entry.body.op.recovery_wrap_info()
        && let Ok(rec_wrap_bytes) = recovery_wrap.to_canonical_cbor()
    {
        pen.latest_recovery_wrap = Some((new_owner_epoch, rec_gmk_epoch, rec_wrap_bytes));
    }

    if is_gmk_rotate
        || new_owner_epoch != prev_owner_epoch
        || new_gmk_epoch != prev_gmk_epoch
        || staged.is_frozen()
        || staged.is_pending_delete()
    {
        pen.directory = None;
        pen.host_shares.clear();
    }
    if let LogOp::RevokeDevice(ref op) = entry.body.op {
        pen.host_shares.remove(&op.device_pubkey);
        for extra_pk in &op.additional_device_pubkeys {
            pen.host_shares.remove(extra_pk);
        }
    }
    if let LogOp::SetDeviceHost(ref op) = entry.body.op
        && !op.is_host
    {
        pen.host_shares.remove(&op.device_pubkey);
    }
    if let LogOp::DeletePen(ref op) = entry.body.op {
        pen.delete_at_unix = Some(
            op.requested_at_unix
                .saturating_add(hogman_dag::PEN_DELETE_GRACE_SECS) as i64,
        );
        pen.directory = None;
        pen.host_shares.clear();
    } else if matches!(entry.body.op, LogOp::CancelDelete(_)) {
        pen.delete_at_unix = None;
    } else if let LogOp::SelfRevokeDevice(ref op) = entry.body.op {
        pen.host_shares.remove(&op.device_pubkey);
    }

    let auth_changed = staged.active_devices().len() != prev_active_len
        || new_owner_epoch != prev_owner_epoch
        || staged.is_frozen()
        || staged.is_pending_delete() != prev_pending_delete;
    pen.state = staged;

    let watch_ev = WatchEvent {
        group_id: group_id.to_hex(),
        seq: new_seq,
        owner_epoch: new_owner_epoch,
        entry_hash: entry_hash.to_hex(),
        entry_cbor_hex: hex::encode(&entry_cbor),
        checkpoint_blob_cbor_hex: cp_blob.map(|(_, raw)| hex::encode(raw)),
    };
    let _ = pen.watch_tx.send(watch_ev);
    if auth_changed {
        let cur = *pen.watch_auth_tx.borrow();
        let _ = pen.watch_auth_tx.send(cur.saturating_add(1));
    }

    let resp_json = commit_response_json(&pen.state, entry_hash, &fleet);

    json_resp(StatusCode::CREATED, resp_json)
}

async fn handle_submit_equivocation(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::POST, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let cbor = match extract_cbor_or_json::<SubmitEquivocationRequest, _>(&headers, &body, |j| {
        j.entry_cbor_hex
    }) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let candidate = match SignedLogEntry::from_canonical_cbor(&cbor) {
        Ok(e) => e,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let mut guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !(role.is_owner || role.is_recovery || role.is_active_device) {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    match pen
        .state
        .observe_conflicting_entry_with_verifier(&candidate, &StrictV2Verifier)
    {
        Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) => {
            pen.directory = None;
            pen.host_shares.clear();
            let cur = *pen.watch_auth_tx.borrow();
            let _ = pen.watch_auth_tx.send(cur.saturating_add(1));
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "outcome": "frozen",
                    "frozen": true,
                    "owner_epoch": owner_epoch,
                    "equiv_seq": seq,
                }),
            )
        }
        Ok(EquivocationOutcome::Identical) => json_resp(
            StatusCode::OK,
            serde_json::json!({ "outcome": "identical", "frozen": false }),
        ),
        Ok(EquivocationOutcome::IgnoredRetiredEpoch {
            retired_owner_epoch,
            seq,
        }) => json_resp(
            StatusCode::OK,
            serde_json::json!({
                "outcome": "ignored_retired_epoch",
                "frozen": false,
                "retired_owner_epoch": retired_owner_epoch,
                "seq": seq,
            }),
        ),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn handle_get_entries(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<EntriesQuery>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    {
        let guard = st.inner.lock().unwrap();
        if let Some((status, ref msg)) = guard.faults.entries_status {
            return err_resp(status, msg.clone());
        }
        if let Some(ref raw) = guard.faults.entries_raw_body {
            return (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
                raw.clone(),
            )
                .into_response();
        }
    }

    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let since_seq = query.since_seq.unwrap_or(0);
    let limit = match query.limit {
        Some(0) => return err_resp(StatusCode::BAD_REQUEST, "limit must be at least 1"),
        Some(n) => n.min(MAX_ENTRIES_PAGE_LIMIT),
        None => DEFAULT_ENTRIES_PAGE_LIMIT,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.can_read_pen() {
        return err_resp(
            StatusCode::FORBIDDEN,
            "caller is not an active member, owner, or recovery key of this pen",
        );
    }
    let mut page = if let Some(max_seq) = guard
        .faults
        .stale_head_limit_on_entries
        .filter(|&lim| lim >= 1 && lim < pen.state.head_seq())
    {
        match build_stale_entries_page_json(
            group_id,
            pen,
            &guard.fleet_relay_urls,
            since_seq,
            limit,
            max_seq,
        ) {
            Some(p) => p,
            None => {
                build_entries_page_json(group_id, pen, &guard.fleet_relay_urls, since_seq, limit)
            }
        }
    } else {
        build_entries_page_json(group_id, pen, &guard.fleet_relay_urls, since_seq, limit)
    };
    if let Some(ref ov) = guard.faults.entries_meta_override
        && let Some(obj) = page.as_object_mut()
    {
        if let Some(hs) = ov.head_seq {
            obj.insert("head_seq".to_owned(), serde_json::json!(hs));
        }
        if let Some(oe) = ov.owner_epoch {
            obj.insert("owner_epoch".to_owned(), serde_json::json!(oe));
        }
        if let Some(fr) = ov.frozen {
            obj.insert("frozen".to_owned(), serde_json::json!(fr));
        }
    }
    json_resp(StatusCode::OK, page)
}

fn build_stale_entries_page_json(
    group_id: GroupId,
    pen: &MockPen,
    fleet: &[String],
    since_seq: u64,
    limit: usize,
    max_seq: u64,
) -> Option<serde_json::Value> {
    let first = pen.all_entries.get(&1)?;
    let genesis = SignedLogEntry::from_canonical_cbor(&first.cbor_bytes).ok()?;
    let mut stale_state =
        AuthorityState::from_genesis_with_verifier(genesis, &StrictV2Verifier).ok()?;
    let mut stale_active: BTreeMap<u64, &MockStoredEntry> = BTreeMap::new();
    stale_active.insert(1, first);
    for (&seq, stored) in pen.all_entries.range(2..=max_seq) {
        let entry = SignedLogEntry::from_canonical_cbor(&stored.cbor_bytes).ok()?;
        let cp_blob = match &entry.body.op {
            LogOp::EmitCheckpoint(cp) => pen
                .checkpoints
                .get(&cp.checkpoint_blob_hash)
                .and_then(|raw| CheckpointBlob::from_canonical_cbor(raw).ok()),
            _ => None,
        };
        stale_state
            .apply_entry_with_verifier(entry.clone(), cp_blob, &StrictV2Verifier)
            .ok()?;
        if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
            stale_active.retain(|&s, e| e.is_spine || s >= seq);
        }
        stale_active.insert(seq, stored);
    }

    let matching: Vec<&MockStoredEntry> = stale_active
        .range((since_seq.saturating_add(1))..)
        .map(|(_, &e)| e)
        .collect();
    let has_more = matching.len() > limit;
    let slice = &matching[..matching.len().min(limit)];
    let wire_entries: Vec<WireStoredEntry> = slice
        .iter()
        .map(|e| WireStoredEntry {
            seq: e.seq,
            owner_epoch: e.owner_epoch,
            entry_hash: e.entry_hash.to_hex(),
            is_spine: e.is_spine,
            entry_cbor_hex: hex::encode(&e.cbor_bytes),
        })
        .collect();
    let next_since_seq = slice.last().map_or(since_seq, |e| e.seq);
    let (pinned_relay_url, allowed_relay_urls) = relay_fields(fleet);
    Some(serde_json::json!({
        "group_id": group_id.to_hex(),
        "head_seq": stale_state.head_seq(),
        "head_hash": stale_state.head_hash().to_hex(),
        "owner_epoch": stale_state.owner_epoch(),
        "recovery_epoch": stale_state.recovery_epoch(),
        "gmk_epoch": stale_state.gmk_epoch(),
        "frozen": stale_state.is_frozen(),
        "delete_at_unix": pen.delete_at_unix,
        "plan_tier": pen.plan_tier,
        "pinned_relay_url": pinned_relay_url,
        "allowed_relay_urls": allowed_relay_urls,
        "entries": wire_entries,
        "has_more": has_more,
        "next_since_seq": next_since_seq,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryChallengeRequest {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryLookupRequest {
    challenge_hex: String,
}

fn recovery_challenge_hmac_input(nonce: &[u8; 16], expires_at_unix: i64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(RECOVERY_CHALLENGE_DOMAIN.len() + 16 + 8);
    msg.extend_from_slice(RECOVERY_CHALLENGE_DOMAIN);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&expires_at_unix.to_be_bytes());
    msg
}

async fn handle_recovery_challenge(State(st): State<AppState>, body: Bytes) -> Response {
    if !body.is_empty() && serde_json::from_slice::<RecoveryChallengeRequest>(&body).is_err() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "recovery challenge body must be an empty JSON object {}",
        );
    }
    let mut nonce = [0u8; 16];
    if SystemRandom::new().fill(&mut nonce).is_err() {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CSPRNG failed generating recovery challenge",
        );
    }
    let expires_at_unix = unix_now_secs().saturating_add(RECOVERY_CHALLENGE_TTL_SECS);
    let key_bytes = st.inner.lock().unwrap().recovery_challenge_hmac_key;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    let msg = recovery_challenge_hmac_input(&nonce, expires_at_unix);
    let tag = hmac::sign(&key, &msg);

    let mut raw = Vec::with_capacity(RECOVERY_CHALLENGE_BYTES);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&expires_at_unix.to_be_bytes());
    raw.extend_from_slice(tag.as_ref());

    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "challenge_hex": hex::encode(raw),
            "expires_at_unix": expires_at_unix,
        }),
    )
}

async fn handle_recovery_lookup(
    State(st): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // 1. Verify caller Ed25519 request-proof signature FIRST before touching challenge/replay state.
    let caller = match verify_request_auth(&headers, &Method::POST, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };

    // 2. Parse strictly slug-blind `{ "challenge_hex": ... }` JSON body.
    let req: RecoveryLookupRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    let raw_challenge = match decode_hex_fixed::<RECOVERY_CHALLENGE_BYTES>(
        &req.challenge_hex,
        "challenge_hex",
    ) {
        Ok(b) => b,
        Err(_) => return err_resp(StatusCode::UNAUTHORIZED, "invalid recovery challenge"),
    };
    let nonce: [u8; 16] = raw_challenge[..16].try_into().expect("16-byte nonce");
    let expires_at_unix = i64::from_be_bytes(
        raw_challenge[16..24]
            .try_into()
            .expect("8-byte expires_at_unix"),
    );
    let tag = &raw_challenge[24..];

    let now = unix_now_secs();
    let mut guard = st.inner.lock().unwrap();
    let key = hmac::Key::new(hmac::HMAC_SHA256, &guard.recovery_challenge_hmac_key);
    let msg = recovery_challenge_hmac_input(&nonce, expires_at_unix);
    if hmac::verify(&key, &msg, tag).is_err() {
        return err_resp(StatusCode::UNAUTHORIZED, "invalid recovery challenge");
    }
    if now > expires_at_unix {
        return err_resp(StatusCode::UNAUTHORIZED, "expired recovery challenge");
    }

    // 3. Evict expired consumed challenges, reject replays, and record ONLY after auth + HMAC pass.
    guard.consumed_recovery_challenges.retain(|_, exp| *exp >= now);
    let challenge_vec = raw_challenge.to_vec();
    if guard
        .consumed_recovery_challenges
        .contains_key(&challenge_vec)
    {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "recovery challenge already consumed",
        );
    }
    if guard.consumed_recovery_challenges.len() >= MAX_CONSUMED_RECOVERY_CHALLENGES
        && let Some(oldest_key) = guard
            .consumed_recovery_challenges
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
    {
        guard.consumed_recovery_challenges.remove(&oldest_key);
    }
    guard
        .consumed_recovery_challenges
        .insert(challenge_vec, expires_at_unix);

    // 4. Match strictly by active `pk_recovery == caller`: 0 or >1 matches -> uniform 404!
    type RecoveryLookupMatch = (GroupId, Option<(u64, u64, Vec<u8>)>);
    let mut matches: Vec<RecoveryLookupMatch> = guard
        .pens
        .iter()
        .filter(|(_, pen)| pen.state.pk_recovery() == caller)
        .map(|(&gid, pen)| (gid, pen.latest_recovery_wrap.clone()))
        .collect();
    if matches.len() != 1 {
        return err_resp(
            StatusCode::NOT_FOUND,
            "pen not found or recovery key mismatch",
        );
    }
    let (group_id, stored_wrap) = matches.pop().expect("single match checked");
    let (pinned_relay_url, allowed_relay_urls) = relay_fields(&guard.fleet_relay_urls);
    let effective_wrap = if guard.faults.omit_recovery_wrap_on_lookup {
        None
    } else if let Some(ref overridden) = guard.faults.override_recovery_wrap_on_lookup {
        Some(overridden.clone())
    } else {
        stored_wrap
    };
    let (wrap_oe, wrap_ge, wrap_hex) = match effective_wrap {
        Some((oe, ge, bytes)) => (Some(oe), Some(ge), Some(hex::encode(bytes))),
        None => (None, None, None),
    };
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "group_id": group_id.to_hex(),
            "pinned_relay_url": pinned_relay_url,
            "allowed_relay_urls": allowed_relay_urls,
            "recovery_wrap_owner_epoch": wrap_oe,
            "recovery_wrap_gmk_epoch": wrap_ge,
            "recovery_wrap_cbor_hex": wrap_hex,
        }),
    )
}

async fn handle_get_wrap(
    State(st): State<AppState>,
    Path((group_id_hex, owner_epoch, gmk_epoch, device_pubkey_hex)): Path<(
        String,
        u64,
        u64,
        String,
    )>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let target = match decode_hex_fixed::<32>(&device_pubkey_hex, "device_pubkey") {
        Ok(b) => Ed25519PublicKey(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.is_active_device || role.is_frozen || caller != target {
        return err_resp(
            StatusCode::FORBIDDEN,
            "devices may fetch ONLY their own WrappedGmk blob while active",
        );
    }
    let key = WrapBlobKey::new(group_id, owner_epoch, gmk_epoch, target);
    match pen.wraps.get(&key) {
        Some(bytes) => cbor_resp(StatusCode::OK, bytes.clone()),
        None => err_resp(StatusCode::NOT_FOUND, "wrap blob not found"),
    }
}

async fn handle_get_checkpoint(
    State(st): State<AppState>,
    Path((group_id_hex, blob_hash_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let blob_hash = match decode_hex_fixed::<32>(&blob_hash_hex, "blob_hash") {
        Ok(b) => EntryHash(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    match pen.checkpoints.get(&blob_hash) {
        Some(bytes) => cbor_resp(StatusCode::OK, bytes.clone()),
        None => err_resp(StatusCode::NOT_FOUND, "checkpoint blob not found"),
    }
}

async fn handle_put_directory(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::PUT, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if body.len() > MAX_DIRECTORY_BODY_BYTES {
        return err_resp(StatusCode::BAD_REQUEST, "directory snapshot too large");
    }
    let snapshot = match SignedDirectorySnapshot::from_canonical_cbor(&body) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if snapshot.body.group_id != group_id || snapshot.body.dir_seq == 0 {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid directory group_id or dir_seq",
        );
    }

    let mut guard = st.inner.lock().unwrap();
    if let Some((status, ref msg)) = guard.faults.put_directory_status {
        return err_resp(status, msg.clone());
    }
    let Some(pen) = guard.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.is_owner || role.is_frozen {
        return err_resp(
            StatusCode::FORBIDDEN,
            "only active pk_owner may update pen directory",
        );
    }
    let pk_owner = pen.state.pk_owner();
    if snapshot.body.author != pk_owner {
        return err_resp(StatusCode::FORBIDDEN, "directory author mismatch");
    }
    if snapshot.body.owner_epoch != pen.state.owner_epoch()
        || snapshot.body.gmk_epoch != pen.state.gmk_epoch()
    {
        return err_resp(StatusCode::CONFLICT, "directory epoch mismatch");
    }
    if let Err(e) = snapshot.verify_signature(&pk_owner) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Some((oe, ge, ex_seq, _)) = pen.directory
        && oe == snapshot.body.owner_epoch
        && ge == snapshot.body.gmk_epoch
        && snapshot.body.dir_seq <= ex_seq
    {
        return err_resp(
            StatusCode::CONFLICT,
            "directory dir_seq must strictly increase",
        );
    }

    pen.directory = Some((
        snapshot.body.owner_epoch,
        snapshot.body.gmk_epoch,
        snapshot.body.dir_seq,
        body.to_vec(),
    ));
    let _ = pen.dir_watch_tx.send_replace(Some(DirectoryUpdateEvent {
        group_id: group_id.to_hex(),
        owner_epoch: snapshot.body.owner_epoch,
        gmk_epoch: snapshot.body.gmk_epoch,
        dir_seq: snapshot.body.dir_seq,
    }));

    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "owner_epoch": snapshot.body.owner_epoch,
            "gmk_epoch": snapshot.body.gmk_epoch,
            "dir_seq": snapshot.body.dir_seq,
        }),
    )
}

async fn handle_get_directory(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    {
        let guard = st.inner.lock().unwrap();
        if let Some((status, ref msg)) = guard.faults.directory_status {
            return err_resp(status, msg.clone());
        }
        if let Some(ref raw) = guard.faults.directory_raw_body {
            return cbor_resp(StatusCode::OK, raw.clone());
        }
    }

    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
        return err_resp(
            StatusCode::FORBIDDEN,
            "caller is not authorized to read pen directory",
        );
    }
    if pen.state.is_frozen() || pen.state.is_pending_delete() {
        return err_resp(StatusCode::NOT_FOUND, "directory snapshot not found");
    }
    match &pen.directory {
        Some((oe, ge, _, bytes))
            if *oe == pen.state.owner_epoch() && *ge == pen.state.gmk_epoch() =>
        {
            cbor_resp(StatusCode::OK, bytes.clone())
        }
        _ => err_resp(StatusCode::NOT_FOUND, "directory snapshot not found"),
    }
}

async fn handle_put_host_shares(
    State(st): State<AppState>,
    Path((group_id_hex, host_pubkey_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let host_pubkey = match decode_hex_fixed::<32>(&host_pubkey_hex, "host_pubkey") {
        Ok(b) => Ed25519PublicKey(b),
        Err(r) => return r,
    };
    if let Some(pen) = st.inner.lock().unwrap().pens.get_mut(&group_id) {
        pen.put_host_shares_attempts = pen.put_host_shares_attempts.saturating_add(1);
    }
    if body.len() > MAX_HOST_SHARES_HTTP_BODY_BYTES {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "host shares HTTP body exceeds maximum allowed size",
        );
    }
    let caller = match verify_request_auth(&headers, &Method::PUT, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if caller != host_pubkey {
        return err_resp(
            StatusCode::FORBIDDEN,
            "authenticated signer must match path host_pubkey",
        );
    }
    if let Some((status, msg)) = st
        .inner
        .lock()
        .unwrap()
        .faults
        .put_host_shares_status
        .clone()
    {
        return err_resp(status, &msg);
    }

    let req: PutHostSharesRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    if req.signed_host_shares_cbor_hex.len() > HOST_SHARES_MAX_BYTES * 2 {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!(
                "signed_host_shares_cbor_hex exceeds maximum {HOST_SHARES_MAX_BYTES} byte limit"
            ),
        );
    }
    let cbor_bytes = match hex::decode(&req.signed_host_shares_cbor_hex) {
        Ok(b) => b,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid signed_host_shares_cbor_hex: {e}"),
            );
        }
    };
    if cbor_bytes.len() > HOST_SHARES_MAX_BYTES {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!("SignedHostShares exceeds maximum size of {HOST_SHARES_MAX_BYTES} bytes"),
        );
    }
    let signed = match SignedHostShares::from_canonical_cbor(&cbor_bytes) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if signed.group_id != group_id {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "SignedHostShares group_id mismatch",
        );
    }
    if signed.host_pubkey != host_pubkey {
        return err_resp(
            StatusCode::FORBIDDEN,
            "SignedHostShares host_pubkey mismatch",
        );
    }
    if let Err(e) = signed.verify_signature_only() {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let canonical_cbor = match signed.to_canonical_cbor() {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if canonical_cbor.len() > HOST_SHARES_MAX_BYTES {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!("SignedHostShares exceeds maximum size of {HOST_SHARES_MAX_BYTES} bytes"),
        );
    }

    let mut guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.is_active_host || role.is_frozen {
        return err_resp(
            StatusCode::FORBIDDEN,
            "caller is not an active host of an unfrozen pen",
        );
    }
    let current_gmk_epoch = pen.state.gmk_epoch();
    if signed.gmk_epoch != current_gmk_epoch {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "SignedHostShares gmk_epoch {} does not match current gmk_epoch {current_gmk_epoch}",
                signed.gmk_epoch
            ),
        );
    }
    if let Some((ex_gmk, ex_seq, _)) = pen.host_shares.get(&host_pubkey)
        && (signed.gmk_epoch, signed.shares_seq) <= (*ex_gmk, *ex_seq)
    {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "host_shares (gmk_epoch={}, shares_seq={}) must strictly exceed existing ({ex_gmk}, {ex_seq})",
                signed.gmk_epoch, signed.shares_seq
            ),
        );
    }

    let host_pubkey_hex = host_pubkey.to_hex();
    pen.host_shares.insert(
        host_pubkey,
        (signed.gmk_epoch, signed.shares_seq, canonical_cbor),
    );
    let _ = pen
        .host_shares_watch_tx
        .send_replace(Some(HostSharesUpdateEvent {
            host_pubkey: host_pubkey_hex.clone(),
            gmk_epoch: signed.gmk_epoch,
            shares_seq: signed.shares_seq,
        }));

    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "host_pubkey": host_pubkey_hex,
            "gmk_epoch": signed.gmk_epoch,
            "shares_seq": signed.shares_seq,
        }),
    )
}

async fn handle_get_host_shares(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
        return err_resp(
            StatusCode::FORBIDDEN,
            "caller is not authorized to read host shares for this pen",
        );
    }
    let current_gmk_epoch = pen.state.gmk_epoch();
    let mut hosts = Vec::new();
    if !pen.state.is_frozen() {
        for (pk, (gmk_epoch, shares_seq, cbor)) in &pen.host_shares {
            if pen.state.is_host_active(pk) && *gmk_epoch == current_gmk_epoch {
                hosts.push(StoredHostShares {
                    host_pubkey: pk.to_hex(),
                    gmk_epoch: *gmk_epoch,
                    shares_seq: *shares_seq,
                    signed_host_shares_cbor_hex: hex::encode(cbor),
                });
            }
        }
        hosts.sort_by(|a, b| a.host_pubkey.cmp(&b.host_pubkey));
    }
    json_resp(
        StatusCode::OK,
        HostSharesListResponse {
            group_id: group_id.to_hex(),
            gmk_epoch: current_gmk_epoch,
            hosts,
        },
    )
}

async fn handle_put_revocation_ack(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &method, &uri, &body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let cbor =
        match extract_cbor_or_json::<JsonRevocationAckBody, _>(&headers, &body, |j| j.ack_cbor_hex)
        {
            Ok(b) => b,
            Err(r) => return r,
        };
    let ack = match RevocationAck::from_canonical_cbor(&cbor) {
        Ok(a) => a,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if ack.body.group_id != group_id || ack.body.host_pubkey != caller {
        return err_resp(
            StatusCode::FORBIDDEN,
            "RevocationAck group_id or host_pubkey mismatch",
        );
    }
    if let Err(e) = ack.verify() {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let mut guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.is_active_host || role.is_frozen {
        return err_resp(
            StatusCode::FORBIDDEN,
            "RevocationAck signer is not an active host of this pen",
        );
    }
    pen.revocation_acks.insert(caller, (unix_now_secs(), cbor));
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "host_pubkey": ack.body.host_pubkey.to_hex(),
            "owner_epoch": ack.body.owner_epoch,
            "acked_seq": ack.body.acked_seq,
        }),
    )
}

async fn handle_list_revocation_acks(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if (!role.is_owner && !role.is_active_host) || role.is_frozen {
        return err_resp(
            StatusCode::FORBIDDEN,
            "only pk_owner or active hosts may list revocation acks",
        );
    }
    let acks: Vec<serde_json::Value> = pen
        .revocation_acks
        .iter()
        .map(|(pk, (ts, cbor))| {
            serde_json::json!({
                "host_pubkey": pk.to_hex(),
                "updated_at": ts,
                "ack_cbor_hex": hex::encode(cbor),
            })
        })
        .collect();
    json_resp(StatusCode::OK, serde_json::json!({ "acks": acks }))
}

struct SseState {
    inner: Arc<Mutex<MockStoreInner>>,
    group_id: GroupId,
    caller: Ed25519PublicKey,
    backlog: VecDeque<WatchEvent>,
    log_rx: broadcast::Receiver<WatchEvent>,
    dir_rx: watch::Receiver<Option<DirectoryUpdateEvent>>,
    host_shares_rx: watch::Receiver<Option<HostSharesUpdateEvent>>,
    auth_rx: watch::Receiver<u64>,
    drop_rx: watch::Receiver<u64>,
    closing: bool,
}

async fn handle_watch_sse(
    State(st): State<AppState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<SinceSeqQuery>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let caller = match verify_request_auth(&headers, &Method::GET, &uri, &[]) {
        Ok(c) => c,
        Err(r) => return r,
    };

    let initial = {
        let mut guard = st.inner.lock().unwrap();
        let Some(pen) = guard.pens.get_mut(&group_id) else {
            return err_resp(StatusCode::NOT_FOUND, "pen not found");
        };
        if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
            return err_resp(
                StatusCode::FORBIDDEN,
                "caller is not authorized to watch this pen",
            );
        }
        pen.sse_connect_count = pen.sse_connect_count.saturating_add(1);
        let mut backlog = VecDeque::new();
        if let Some(since) = query.since_seq {
            for (_, entry) in pen.active_entries.range((since.saturating_add(1))..) {
                let cp_hex = SignedLogEntry::from_canonical_cbor(&entry.cbor_bytes)
                    .ok()
                    .and_then(|parsed| match parsed.body.op {
                        LogOp::EmitCheckpoint(cp) => pen
                            .checkpoints
                            .get(&cp.checkpoint_blob_hash)
                            .map(hex::encode),
                        _ => None,
                    });
                backlog.push_back(WatchEvent {
                    group_id: group_id.to_hex(),
                    seq: entry.seq,
                    owner_epoch: entry.owner_epoch,
                    entry_hash: entry.entry_hash.to_hex(),
                    entry_cbor_hex: hex::encode(&entry.cbor_bytes),
                    checkpoint_blob_cbor_hex: cp_hex,
                });
            }
        }
        SseState {
            inner: Arc::clone(&st.inner),
            group_id,
            caller,
            backlog,
            log_rx: pen.watch_tx.subscribe(),
            dir_rx: pen.dir_watch_tx.subscribe(),
            host_shares_rx: pen.host_shares_watch_tx.subscribe(),
            auth_rx: pen.watch_auth_tx.subscribe(),
            drop_rx: pen.sse_drop_tx.subscribe(),
            closing: false,
        }
    };

    let live_stream = stream::unfold(initial, |mut s| async move {
        if s.closing {
            return None;
        }
        let is_authorized = |st: &SseState| {
            st.inner
                .lock()
                .unwrap()
                .pens
                .get(&st.group_id)
                .is_some_and(|p| CallerRole::inspect(&p.state, &st.caller).can_read_pen())
        };

        while let Some(ev) = s.backlog.pop_front() {
            if !is_authorized(&s) {
                return None;
            }
            if let Ok(data) = serde_json::to_string(&ev) {
                return Some((
                    Ok::<Event, Infallible>(Event::default().event("log_entry").data(data)),
                    s,
                ));
            }
        }

        loop {
            if !is_authorized(&s) {
                return None;
            }
            tokio::select! {
                biased;
                _ = s.drop_rx.changed() => {
                    return None;
                }
                changed = s.auth_rx.changed() => {
                    if changed.is_err() || !is_authorized(&s) {
                        return None;
                    }
                }
                recv = s.log_rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if !is_authorized(&s) {
                                return None;
                            }
                            if let Ok(data) = serde_json::to_string(&ev) {
                                return Some((
                                    Ok::<Event, Infallible>(Event::default().event("log_entry").data(data)),
                                    s,
                                ));
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            if !is_authorized(&s) {
                                return None;
                            }
                            let data = serde_json::json!({
                                "missed": skipped,
                                "reason": "lagged",
                            })
                            .to_string();
                            s.closing = true;
                            return Some((
                                Ok::<Event, Infallible>(Event::default().event("resync").data(data)),
                                s,
                            ));
                        }
                        Err(RecvError::Closed) => return None,
                    }
                }
                dir_changed = s.dir_rx.changed() => {
                    match dir_changed {
                        Ok(()) => {
                            if !is_authorized(&s) {
                                return None;
                            }
                            let maybe_ev = s.dir_rx.borrow_and_update().clone();
                            if let Some(ev) = maybe_ev
                                && let Ok(data) = serde_json::to_string(&ev)
                            {
                                return Some((
                                    Ok::<Event, Infallible>(
                                        Event::default().event("directory_updated").data(data),
                                    ),
                                    s,
                                ));
                            }
                        }
                        Err(_) => return None,
                    }
                }
                hs_changed = s.host_shares_rx.changed() => {
                    match hs_changed {
                        Ok(()) => {
                            if !is_authorized(&s) {
                                return None;
                            }
                            let maybe_ev = s.host_shares_rx.borrow_and_update().clone();
                            if let Some(ev) = maybe_ev
                                && let Ok(data) = serde_json::to_string(&ev)
                            {
                                return Some((
                                    Ok::<Event, Infallible>(
                                        Event::default().event("host_shares").data(data),
                                    ),
                                    s,
                                ));
                            }
                        }
                        Err(_) => return None,
                    }
                }
            }
        }
    });

    let boxed: std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(live_stream);
    let mut resp = Sse::new(boxed)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn handle_pobox_open_door(
    State(state): State<AppState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &body) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let payload = match DoorOpenPayload::from_canonical_cbor(&body) {
        Ok(p) => p,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid door payload: {e}"),
            );
        }
    };
    if let Err(e) = payload.verify() {
        return err_resp(StatusCode::BAD_REQUEST, format!("door verify failed: {e}"));
    }
    if payload.group_id != group_id || payload.opener_pubkey != caller {
        return err_resp(
            StatusCode::FORBIDDEN,
            "door payload group_id or opener_pubkey mismatch",
        );
    }

    let mut inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    let allowed = match payload.door_kind {
        DoorKind::JoinPen => role.is_owner,
        DoorKind::AddOwnDevice => role.can_submit_standard(),
    };
    if !allowed {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized to open door");
    }

    let key = hex::encode(payload.door_id);
    inner.pobox_doors.insert(
        key,
        MockPoboxDoor {
            group_id,
            opener_pubkey: caller,
            max_drops: payload.max_drops,
            payload_cbor: body.to_vec(),
            drops: Vec::new(),
        },
    );
    let mut map = CborMapBuilder::new();
    map.insert(1, cbor_bytes(payload.door_id.as_slice()))
        .insert(2, cbor_i64(payload.opened_at_unix))
        .insert(3, cbor_i64(payload.expires_at_unix))
        .insert(4, cbor_u16(u16::from(payload.max_drops)));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::CREATED, resp)
}

async fn handle_pobox_get_door(
    State(state): State<AppState>,
    Path(door_id): Path<String>,
) -> Response {
    let inner = state.inner.lock().unwrap();
    match inner.pobox_doors.get(&door_id) {
        Some(door) if door.drops.len() < usize::from(door.max_drops) => {
            cbor_resp(StatusCode::OK, door.payload_cbor.clone())
        }
        _ => err_resp(StatusCode::NOT_FOUND, "door not found"),
    }
}

async fn handle_pobox_post_door_drop(
    State(state): State<AppState>,
    Path(door_id): Path<String>,
    body: Bytes,
) -> Response {
    let mut inner = state.inner.lock().unwrap();
    match inner.pobox_doors.get_mut(&door_id) {
        Some(door) if door.drops.len() < usize::from(door.max_drops) => {
            door.drops.push(body.to_vec());
            StatusCode::NO_CONTENT.into_response()
        }
        _ => err_resp(StatusCode::NOT_FOUND, "door not found"),
    }
}

async fn handle_pobox_get_door_drops(
    State(state): State<AppState>,
    Path((group_id_hex, door_id)): Path<(String, String)>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &[]) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.can_submit_standard() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    let Some(door) = inner.pobox_doors.get(&door_id) else {
        return err_resp(StatusCode::NOT_FOUND, "door not found");
    };
    if door.group_id != group_id || (door.opener_pubkey != caller && !role.is_owner) {
        return err_resp(StatusCode::FORBIDDEN, "not door opener");
    }
    let items: Vec<Value> = door.drops.iter().cloned().map(Value::Bytes).collect();
    let mut map = CborMapBuilder::new();
    map.insert(1, Value::Array(items));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::OK, resp)
}

async fn handle_pobox_ack_door_drops(
    State(state): State<AppState>,
    Path((group_id_hex, door_id)): Path<(String, String)>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &body) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let drop_ids = match (|| -> Result<HashSet<[u8; 32]>, String> {
        let val = decode_canonical_value_int_keys(&body).map_err(|e| e.to_string())?;
        let mut reader = CborMapReader::new(&val).map_err(|e| e.to_string())?;
        let items = expect_array(reader.take_required(1).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let mut set = HashSet::with_capacity(items.len());
        for item in items {
            set.insert(expect_fixed_bytes::<32>(item).map_err(|e| e.to_string())?);
        }
        reader.finish().map_err(|e| e.to_string())?;
        Ok(set)
    })() {
        Ok(set) => set,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("invalid door drop ack: {e}"),
            );
        }
    };

    let mut inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.can_submit_standard() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    let Some(door) = inner.pobox_doors.get_mut(&door_id) else {
        return err_resp(StatusCode::NOT_FOUND, "door not found");
    };
    if door.group_id != group_id || (door.opener_pubkey != caller && !role.is_owner) {
        return err_resp(StatusCode::FORBIDDEN, "not door opener");
    }
    let before = door.drops.len();
    door.drops
        .retain(|raw| !drop_ids.contains(&compute_door_drop_id(raw)));
    let deleted = (before - door.drops.len()) as u64;
    let mut map = CborMapBuilder::new();
    map.insert(1, cbor_u64(deleted));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::OK, resp)
}

async fn handle_pobox_close_door(
    State(state): State<AppState>,
    Path((group_id_hex, door_id)): Path<(String, String)>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &[]) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let mut inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    if !role.can_submit_standard() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    let allowed = match inner.pobox_doors.get(&door_id) {
        Some(door) => door.group_id == group_id && (door.opener_pubkey == caller || role.is_owner),
        None => return err_resp(StatusCode::NOT_FOUND, "door not found"),
    };
    if !allowed {
        return err_resp(StatusCode::FORBIDDEN, "not door opener");
    }
    inner.pobox_doors.remove(&door_id);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct ShoutsAfterSeqQuery {
    after_seq: Option<u64>,
}

async fn handle_pobox_send_direct(
    State(state): State<AppState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &body) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let envelopes = match (|| -> Result<Vec<Vec<u8>>, String> {
        let val = decode_canonical_value_int_keys(&body).map_err(|e| e.to_string())?;
        let mut r = CborMapReader::new(&val).map_err(|e| e.to_string())?;
        let arr = expect_array(r.take_required(1).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(expect_bytes(item).map_err(|e| e.to_string())?.to_vec());
        }
        r.finish().map_err(|e| e.to_string())?;
        Ok(out)
    })() {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid direct batch: {e}")),
    };

    let mut inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_submit_standard() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }

    let mut accepted = Vec::new();
    for raw in envelopes {
        let env = match DirectEnvelope::from_canonical_cbor(&raw) {
            Ok(e) => e,
            Err(err) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("invalid DirectEnvelope: {err}"),
                );
            }
        };
        pen.pobox_direct
            .entry(env.recipient_device_pubkey.to_hex())
            .or_default()
            .push((env.msg_id, raw));
        accepted.push(cbor_bytes(env.msg_id.as_slice()));
    }
    let mut map = CborMapBuilder::new();
    map.insert(1, Value::Array(accepted))
        .insert(2, Value::Array(Vec::new()));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::OK, resp)
}

async fn handle_pobox_list_direct(
    State(state): State<AppState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &[]) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    let items: Vec<Value> = pen
        .pobox_direct
        .get(&caller.to_hex())
        .into_iter()
        .flatten()
        .map(|(_, raw)| Value::Bytes(raw.clone()))
        .collect();
    let mut map = CborMapBuilder::new();
    map.insert(1, Value::Array(items));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::OK, resp)
}

async fn handle_pobox_ack_direct(
    State(state): State<AppState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &body) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let ack_ids = match (|| -> Result<HashSet<[u8; POBOX_ID_LEN]>, String> {
        let val = decode_canonical_value_int_keys(&body).map_err(|e| e.to_string())?;
        let mut r = CborMapReader::new(&val).map_err(|e| e.to_string())?;
        let arr = expect_array(r.take_required(1).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let mut set = HashSet::with_capacity(arr.len());
        for item in arr {
            set.insert(expect_fixed_bytes::<POBOX_ID_LEN>(item).map_err(|e| e.to_string())?);
        }
        r.finish().map_err(|e| e.to_string())?;
        Ok(set)
    })() {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid direct ack: {e}")),
    };

    let mut inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    let mut deleted = 0u64;
    if let Some(queue) = pen.pobox_direct.get_mut(&caller.to_hex()) {
        let before = queue.len();
        queue.retain(|(id, _)| !ack_ids.contains(id));
        deleted = (before - queue.len()) as u64;
    }
    let mut map = CborMapBuilder::new();
    map.insert(1, cbor_u64(deleted));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::OK, resp)
}

async fn handle_pobox_send_shout(
    State(state): State<AppState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &body) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    if let Err(err) = ShoutEnvelope::from_canonical_cbor(&body) {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!("invalid ShoutEnvelope: {err}"),
        );
    }

    let mut inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get_mut(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_submit_standard() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    pen.next_shout_seq = pen.next_shout_seq.saturating_add(1);
    let seq = pen.next_shout_seq;
    pen.pobox_shouts.push((seq, body.to_vec()));
    let mut map = CborMapBuilder::new();
    map.insert(1, cbor_u64(seq));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::CREATED, resp)
}

async fn handle_pobox_list_shouts(
    State(state): State<AppState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<ShoutsAfterSeqQuery>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let caller = match verify_request_auth(&headers, &method, &uri, &[]) {
        Ok(pk) => pk,
        Err(resp) => return resp,
    };
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(resp) => return resp,
    };
    let inner = state.inner.lock().unwrap();
    let Some(pen) = inner.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
        return err_resp(StatusCode::FORBIDDEN, "caller not authorized");
    }
    let after = query.after_seq.unwrap_or(0);
    let rows: Vec<Value> = pen
        .pobox_shouts
        .iter()
        .filter(|(seq, _)| *seq > after)
        .map(|(seq, raw)| Value::Array(vec![cbor_u64(*seq), Value::Bytes(raw.clone())]))
        .collect();
    let mut map = CborMapBuilder::new();
    map.insert(1, Value::Array(rows));
    let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
    cbor_resp(StatusCode::OK, resp)
}
