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

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use futures_util::stream::{self, Stream};
use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, Ed25519PublicKey, Ed25519Signature,
    EncryptedInviteBundle, EntryHash, EquivocationOutcome, FetchToken, FetchTokenHash, GroupId,
    HOST_SHARES_MAX_BYTES, INVITE_BUNDLE_MAX_BYTES, InviteId, InviteSubmission, LogOp,
    RevocationAck, SealedDeviceAddEnvelope, SignedDirectorySnapshot, SignedHostShares,
    SignedLogEntry, SignupAdmissionVoucher, StrictV2Verifier, SubmitToken, SubmitTokenHash,
    WrapBlobKey, WrappedGmk, hash_fetch_token, verify_submit_token,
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

struct MockPen {
    state: AuthorityState,
    /// Complete history of non-rolled-back entries by `seq` (for `RotateOwner` restoration).
    all_entries: BTreeMap<u64, MockStoredEntry>,
    /// Active (non-compacted, non-rolled-back) entries returned by `GET /entries`.
    active_entries: BTreeMap<u64, MockStoredEntry>,
    wraps: HashMap<WrapBlobKey, Vec<u8>>,
    checkpoints: HashMap<EntryHash, Vec<u8>>,
    /// `(owner_epoch, gmk_epoch, dir_seq, raw_cbor)`
    directory: Option<(u64, u64, u64, Vec<u8>)>,
    /// `host_pubkey -> (gmk_epoch, shares_seq, canonical_cbor)`
    host_shares: HashMap<Ed25519PublicKey, (u64, u64, Vec<u8>)>,
    revocation_acks: HashMap<Ed25519PublicKey, (i64, Vec<u8>)>,
    admission_voucher: Option<SignupAdmissionVoucher>,
    plan_tier: String,
    delete_at_unix: Option<i64>,
    watch_tx: broadcast::Sender<WatchEvent>,
    dir_watch_tx: watch::Sender<Option<DirectoryUpdateEvent>>,
    host_shares_watch_tx: watch::Sender<Option<HostSharesUpdateEvent>>,
    watch_auth_tx: watch::Sender<u64>,
}

#[derive(Debug, Clone)]
struct MockInvite {
    group_id: GroupId,
    invite_id: InviteId,
    submit_token_hash: SubmitTokenHash,
    fetch_token_hash: Option<FetchTokenHash>,
    enc_bundle_cbor: Option<Vec<u8>>,
    requester_device_pubkey: Option<Ed25519PublicKey>,
    sealed_device_add_envelope_cbor: Option<Vec<u8>>,
    step2_submission_cbor: Option<Vec<u8>>,
    submitted_device_pubkey: Option<Ed25519PublicKey>,
    consumed: bool,
    expires_at: i64,
}

struct MockStoreInner {
    fleet_relay_urls: Vec<String>,
    pens: HashMap<GroupId, MockPen>,
    invites: HashMap<InviteId, MockInvite>,
    active_subscription_pens: HashSet<GroupId>,
    faults: MockFaults,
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
        let inner = Arc::new(Mutex::new(MockStoreInner {
            fleet_relay_urls,
            pens: HashMap::new(),
            invites: HashMap::new(),
            active_subscription_pens: HashSet::new(),
            faults: MockFaults::default(),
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

    /// Returns `true` if `invite_id` currently stores an encrypted bundle or fetch token hash.
    pub fn invite_has_stored_bundle(&self, invite_id: &InviteId) -> bool {
        self.inner
            .lock()
            .unwrap()
            .invites
            .get(invite_id)
            .is_some_and(|i| i.enc_bundle_cbor.is_some() || i.fetch_token_hash.is_some())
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

    /// Shuts down the loopback mock registry server cleanly.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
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
            "/v2/invites/{invite_id}/bundle",
            post(handle_fetch_invite_bundle),
        )
        .route(
            "/v2/pens/{group_id}/invites",
            post(handle_register_invite).get(handle_list_invites),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}",
            get(handle_get_invite),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}/submission",
            get(handle_get_invite),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}/submit",
            post(handle_submit_invite),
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
struct RegisterInviteRequest {
    invite_id: String,
    submit_token_hash: String,
    ttl_secs: u64,
    #[serde(default)]
    fetch_token_hash_hex: Option<String>,
    #[serde(default)]
    enc_bundle_cbor_hex: Option<String>,
    #[serde(default)]
    sealed_device_add_envelope_cbor_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FetchInviteBundleRequest {
    fetch_token_hex: String,
}

#[derive(Debug, Deserialize)]
struct JsonRevocationAckBody {
    ack_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
struct JsonInviteSubmitBody {
    submission_cbor_hex: String,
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

fn extract_submit_token(headers: &HeaderMap) -> Result<SubmitToken, Response> {
    let raw = if let Some(v) = headers.get(HEADER_SUBMIT_TOKEN) {
        v.to_str()
            .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid submit token header"))?
    } else if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let s = auth
            .to_str()
            .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid Authorization header"))?;
        let mut parts = s.split_ascii_whitespace();
        match (parts.next(), parts.next(), parts.next()) {
            (Some(scheme), Some(tok), None) if scheme.eq_ignore_ascii_case("bearer") => tok,
            _ => {
                return Err(err_resp(
                    StatusCode::UNAUTHORIZED,
                    "invalid Authorization header",
                ));
            }
        }
    } else {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "missing submit_token"));
    };
    let bytes = decode_hex_fixed::<32>(raw, "submit_token")
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid submit_token hex"))?;
    Ok(SubmitToken::from_bytes(bytes))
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
    let (initial_dev_pk, initial_wrap_cbor) = match &entry.body.op {
        LogOp::Genesis(g) if g.pk_owner == caller && entry.body.author == caller => {
            let wrap_cbor = match g.initial_device_wrap.to_canonical_cbor() {
                Ok(b) => b,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
            };
            (g.initial_device_pubkey, wrap_cbor)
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

    let mut resp_json = commit_response_json(&state, entry_hash, &guard.fleet_relay_urls);
    resp_json["plan_tier"] = serde_json::json!(plan_tier);
    guard.pens.insert(
        group_id,
        MockPen {
            state,
            all_entries,
            active_entries,
            wraps,
            checkpoints: HashMap::new(),
            directory: None,
            host_shares: HashMap::new(),
            revocation_acks: HashMap::new(),
            admission_voucher: req.admission_voucher,
            plan_tier,
            delete_at_unix: None,
            watch_tx,
            dir_watch_tx,
            host_shares_watch_tx,
            watch_auth_tx,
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

    // Update entries maps according to op semantics (RotateOwner rollback, EmitCheckpoint compaction).
    let stored = MockStoredEntry {
        seq: new_seq,
        owner_epoch: new_owner_epoch,
        entry_hash,
        is_spine,
        cbor_bytes: entry_cbor.clone(),
    };

    if let LogOp::RotateOwner(ref ro) = entry.body.op {
        pen.all_entries.retain(|&seq, _| seq <= ro.rollback_to_seq);
        pen.active_entries.clear();
        for &active_s in staged.active_seqs() {
            if let Some(e) = pen.all_entries.get(&active_s) {
                pen.active_entries.insert(active_s, e.clone());
            }
        }
    } else if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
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
    let mut added_device_pk = None;
    if let LogOp::AddDevice(ref add) = entry.body.op {
        if let Ok(wrap_bytes) = add.device_wrap.to_canonical_cbor() {
            let key = staged.wrap_blob_key_for(add.device_pubkey);
            pen.wraps.insert(key, wrap_bytes);
        }
        added_device_pk = Some(add.device_pubkey);
    }
    for (k, v) in extra_wraps {
        pen.wraps.insert(k, v);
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
    let mut clear_pen_invites = false;
    let mut self_revoked_pk: Option<Ed25519PublicKey> = None;
    if let LogOp::DeletePen(ref op) = entry.body.op {
        pen.delete_at_unix = Some(
            op.requested_at_unix
                .saturating_add(hogman_dag::PEN_DELETE_GRACE_SECS) as i64,
        );
        pen.directory = None;
        pen.host_shares.clear();
        clear_pen_invites = true;
    } else if matches!(entry.body.op, LogOp::CancelDelete(_)) {
        pen.delete_at_unix = None;
    } else if let LogOp::SelfRevokeDevice(ref op) = entry.body.op {
        pen.host_shares.remove(&op.device_pubkey);
        self_revoked_pk = Some(op.device_pubkey);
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

    // Consume pending invite matching the newly added device_pubkey (clears encrypted bundle).
    if let Some(dev_pk) = added_device_pk {
        for inv in guard.invites.values_mut() {
            if inv.group_id == group_id && inv.submitted_device_pubkey == Some(dev_pk) {
                inv.enc_bundle_cbor = None;
                inv.fetch_token_hash = None;
                inv.consumed = true;
            }
        }
    }
    if clear_pen_invites {
        guard.invites.retain(|_, inv| inv.group_id != group_id);
    } else if let Some(revoked_pk) = self_revoked_pk {
        guard.invites.retain(|_, inv| {
            !(inv.group_id == group_id
                && (inv.requester_device_pubkey == Some(revoked_pk)
                    || inv.submitted_device_pubkey == Some(revoked_pk)))
        });
    }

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
    let page = build_entries_page_json(group_id, pen, &guard.fleet_relay_urls, since_seq, limit);
    json_resp(StatusCode::OK, page)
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

async fn handle_register_invite(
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
    let req: RegisterInviteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    let invite_id = match decode_hex_fixed::<16>(&req.invite_id, "invite_id") {
        Ok(b) => InviteId(b),
        Err(r) => return r,
    };
    let submit_token_hash =
        match decode_hex_fixed::<32>(&req.submit_token_hash, "submit_token_hash") {
            Ok(b) => SubmitTokenHash(b),
            Err(r) => return r,
        };
    if req.ttl_secs == 0 || req.ttl_secs > MAX_INVITE_TTL_SECS {
        return err_resp(StatusCode::BAD_REQUEST, "invite ttl_secs out of bounds");
    }

    let (fetch_token_hash, enc_bundle_cbor) =
        match (&req.fetch_token_hash_hex, &req.enc_bundle_cbor_hex) {
            (None, None) => (None, None),
            (Some(_), None) | (None, Some(_)) => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "fetch_token_hash_hex and enc_bundle_cbor_hex must be provided together",
                );
            }
            (Some(fth_hex), Some(bundle_hex)) => {
                let fth = match decode_hex_fixed::<32>(fth_hex, "fetch_token_hash_hex") {
                    Ok(b) => FetchTokenHash::from_bytes(b),
                    Err(r) => return r,
                };
                if bundle_hex.len() > INVITE_BUNDLE_MAX_BYTES * 2 {
                    return err_resp(StatusCode::BAD_REQUEST, "enc_bundle_cbor exceeds max size");
                }
                let raw = match hex::decode(bundle_hex) {
                    Ok(b) => b,
                    Err(e) => {
                        return err_resp(
                            StatusCode::BAD_REQUEST,
                            format!("invalid enc_bundle_cbor_hex: {e}"),
                        );
                    }
                };
                if raw.len() > INVITE_BUNDLE_MAX_BYTES {
                    return err_resp(StatusCode::BAD_REQUEST, "enc_bundle_cbor exceeds max size");
                }
                if let Err(e) = EncryptedInviteBundle::from_canonical_cbor(&raw) {
                    return err_resp(StatusCode::BAD_REQUEST, e.to_string());
                }
                (Some(fth), Some(raw))
            }
        };

    let parsed_device_add: Option<(SealedDeviceAddEnvelope, Vec<u8>)> = match &req
        .sealed_device_add_envelope_cbor_hex
    {
        Some(env_hex) => {
            if fetch_token_hash.is_none() || enc_bundle_cbor.is_none() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "device-add invites must include fetch_token_hash_hex and enc_bundle_cbor_hex",
                );
            }
            if env_hex.len() > 8192 * 2 {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "sealed_device_add_envelope_cbor exceeds max size",
                );
            }
            let raw = match hex::decode(env_hex) {
                Ok(b) => b,
                Err(e) => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        format!("invalid sealed_device_add_envelope_cbor_hex: {e}"),
                    );
                }
            };
            let env = match SealedDeviceAddEnvelope::from_canonical_cbor(&raw) {
                Ok(e) => e,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
            };
            if let Err(e) = env.verify_device_add_envelope_sig() {
                return err_resp(StatusCode::BAD_REQUEST, e.to_string());
            }
            if env.group_id != group_id
                || env.invite_id != invite_id
                || env.requester_device_pubkey != caller
            {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "SealedDeviceAddEnvelope group_id, invite_id, or requester_device_pubkey mismatch",
                );
            }
            Some((env, raw))
        }
        None => None,
    };

    let mut guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    let role = CallerRole::inspect(&pen.state, &caller);
    let (requester_device_pubkey, sealed_device_add_envelope_cbor) = if let Some((env, raw)) =
        parsed_device_add
    {
        if !role.is_active_device || pen.state.revoked_pubkeys().contains(&caller) || role.is_frozen
        {
            return err_resp(
                StatusCode::FORBIDDEN,
                "only active non-revoked pen devices may register device-add invites",
            );
        }
        if env.owner_epoch != pen.state.owner_epoch() {
            return err_resp(
                StatusCode::CONFLICT,
                "SealedDeviceAddEnvelope owner_epoch does not match current pen owner_epoch",
            );
        }
        if pen.state.owner_ek_hash() != Some(&env.owner_ek_hash) {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "SealedDeviceAddEnvelope owner_ek_hash does not match Layer-0 owner_ek_hash",
            );
        }
        (Some(caller), Some(raw))
    } else {
        if !role.is_owner || role.is_frozen {
            return err_resp(
                StatusCode::FORBIDDEN,
                "only active pk_owner may register invites",
            );
        }
        (None, None)
    };
    if guard.invites.contains_key(&invite_id) {
        return err_resp(StatusCode::CONFLICT, "invite_id already exists");
    }
    let expires_at = unix_now_secs().saturating_add(req.ttl_secs as i64);
    guard.invites.insert(
        invite_id,
        MockInvite {
            group_id,
            invite_id,
            submit_token_hash,
            fetch_token_hash,
            enc_bundle_cbor,
            requester_device_pubkey,
            sealed_device_add_envelope_cbor,
            step2_submission_cbor: None,
            submitted_device_pubkey: None,
            consumed: false,
            expires_at,
        },
    );
    json_resp(
        StatusCode::CREATED,
        serde_json::json!({
            "ok": true,
            "invite_id": req.invite_id,
            "expires_at": expires_at,
        }),
    )
}

async fn handle_list_invites(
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
    if !role.is_owner || role.is_frozen {
        return err_resp(
            StatusCode::FORBIDDEN,
            "only active pk_owner may list pending device-add invites",
        );
    }

    let now = unix_now_secs();
    let mut items: Vec<&MockInvite> = guard
        .invites
        .values()
        .filter(|inv| {
            inv.group_id == group_id
                && !inv.consumed
                && now < inv.expires_at
                && inv.sealed_device_add_envelope_cbor.is_some()
                && inv.requester_device_pubkey.is_some()
        })
        .collect();
    items.sort_by_key(|inv| inv.invite_id);

    let wire: Vec<serde_json::Value> = items
        .into_iter()
        .map(|inv| {
            serde_json::json!({
                "invite_id": hex::encode(inv.invite_id.as_bytes()),
                "requester_device_pubkey": inv.requester_device_pubkey.expect("checked").to_hex(),
                "sealed_device_add_envelope_cbor_hex": hex::encode(
                    inv.sealed_device_add_envelope_cbor.as_ref().expect("checked")
                ),
                "expires_at": inv.expires_at,
                "submitted": inv.step2_submission_cbor.is_some(),
                "submission_cbor_hex": inv.step2_submission_cbor.as_ref().map(hex::encode),
            })
        })
        .collect();

    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "group_id": group_id.to_hex(),
            "invites": wire,
        }),
    )
}

fn uniform_bundle_not_found() -> Response {
    err_resp(StatusCode::NOT_FOUND, "invite bundle not found")
}

async fn handle_fetch_invite_bundle(
    State(st): State<AppState>,
    Path(invite_id_hex): Path<String>,
    body: Bytes,
) -> Response {
    let req: FetchInviteBundleRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    let token_bytes = match decode_hex_fixed::<32>(&req.fetch_token_hex, "fetch_token_hex") {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(iid_bytes) = decode_hex_fixed::<16>(&invite_id_hex, "invite_id") else {
        return uniform_bundle_not_found();
    };
    let invite_id = InviteId(iid_bytes);
    let fetch_token = FetchToken::from_bytes(token_bytes);
    let now = unix_now_secs();

    let guard = st.inner.lock().unwrap();
    let Some(inv) = guard.invites.get(&invite_id) else {
        return uniform_bundle_not_found();
    };
    if inv.consumed || now >= inv.expires_at {
        return uniform_bundle_not_found();
    }
    let Some(pen) = guard.pens.get(&inv.group_id) else {
        return uniform_bundle_not_found();
    };
    if pen.state.is_frozen() || pen.state.is_pending_delete() {
        return uniform_bundle_not_found();
    }
    let (Some(ref stored_hash), Some(bundle)) = (inv.fetch_token_hash, &inv.enc_bundle_cbor) else {
        return uniform_bundle_not_found();
    };
    // Constant-time fetch_token verification; strictly read-only (never mutates invite).
    if !hash_fetch_token(&fetch_token).ct_eq(stored_hash) {
        return uniform_bundle_not_found();
    }
    json_resp(
        StatusCode::OK,
        serde_json::json!({ "enc_bundle_cbor_hex": hex::encode(bundle) }),
    )
}

async fn handle_submit_invite(
    State(st): State<AppState>,
    Path((group_id_hex, invite_id_hex)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let invite_id = match decode_hex_fixed::<16>(&invite_id_hex, "invite_id") {
        Ok(b) => InviteId(b),
        Err(r) => return r,
    };
    let submit_token = match extract_submit_token(&headers) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let cbor_bytes = match extract_cbor_or_json::<JsonInviteSubmitBody, _>(&headers, &body, |j| {
        j.submission_cbor_hex
    }) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let submission = match InviteSubmission::from_canonical_cbor(&cbor_bytes) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if submission.group_id != group_id || submission.invite_id != invite_id {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "InviteSubmission group_id or invite_id mismatch",
        );
    }
    if let Err(e) = submission.verify_public_pops() {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let canonical_cbor = match submission.to_canonical_cbor() {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let mut guard = st.inner.lock().unwrap();
    let Some(pen) = guard.pens.get(&group_id) else {
        return err_resp(StatusCode::NOT_FOUND, "pen not found");
    };
    if pen.state.is_frozen() || pen.state.is_pending_delete() {
        return err_resp(StatusCode::LOCKED, "pen is frozen or pending deletion");
    }
    if let Err(e) = pen
        .state
        .verify_genesis_pin(&submission.genesis_hash, &submission.pk_owner)
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!("InviteSubmission genesis pin verification failed: {e}"),
        );
    }
    let Some(inv) = guard.invites.get_mut(&invite_id) else {
        return err_resp(StatusCode::NOT_FOUND, "invite not found");
    };
    if inv.group_id != group_id {
        return err_resp(StatusCode::NOT_FOUND, "invite not found");
    }
    if unix_now_secs() >= inv.expires_at {
        return err_resp(StatusCode::UNAUTHORIZED, "invite has expired");
    }
    if verify_submit_token(&submit_token, &inv.submit_token_hash).is_err() {
        return err_resp(StatusCode::UNAUTHORIZED, "invalid invite submit_token");
    }
    if inv.step2_submission_cbor.is_some() || inv.consumed {
        return err_resp(
            StatusCode::CONFLICT,
            "invite submission already recorded; single-use invite token may have leaked",
        );
    }
    inv.step2_submission_cbor = Some(canonical_cbor);
    inv.submitted_device_pubkey = Some(submission.device_pubkey);
    json_resp(StatusCode::OK, serde_json::json!({ "ok": true }))
}

async fn handle_get_invite(
    State(st): State<AppState>,
    Path((group_id_hex, invite_id_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(r) => return r,
    };
    let invite_id = match decode_hex_fixed::<16>(&invite_id_hex, "invite_id") {
        Ok(b) => InviteId(b),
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
    if !role.is_owner || role.is_frozen {
        return err_resp(
            StatusCode::FORBIDDEN,
            "only active pk_owner may inspect pending invites",
        );
    }
    let Some(inv) = guard.invites.get(&invite_id) else {
        return err_resp(StatusCode::NOT_FOUND, "invite not found");
    };
    if inv.group_id != group_id {
        return err_resp(StatusCode::NOT_FOUND, "invite not found");
    }
    json_resp(
        StatusCode::OK,
        serde_json::json!({
            "invite_id": hex::encode(inv.invite_id.as_bytes()),
            "expires_at": inv.expires_at,
            "submitted": inv.step2_submission_cbor.is_some(),
            "submission_cbor_hex": inv.step2_submission_cbor.as_ref().map(hex::encode),
        }),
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
        let guard = st.inner.lock().unwrap();
        let Some(pen) = guard.pens.get(&group_id) else {
            return err_resp(StatusCode::NOT_FOUND, "pen not found");
        };
        if !CallerRole::inspect(&pen.state, &caller).can_read_pen() {
            return err_resp(
                StatusCode::FORBIDDEN,
                "caller is not authorized to watch this pen",
            );
        }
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
