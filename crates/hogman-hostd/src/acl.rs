//! Pre-ACL per-`(peer, scope)` cancellation controller, `AuthorityState` wrapper,
//! signed `RevocationAck` emitter, and local-first revocation ingestion (registry
//! watch stream, direct Owner->`hostd` LAN/QUIC push, and peer gossip).
//!
//! Concurrency proof (race-free Pre-ACL registration):
//! 1. `register_and_authorize(peer, scope)` inserts a fresh `CancellationToken` into
//!    `active_sessions[(peer, scope)]` **BEFORE** acquiring `state.read()`.
//! 2. `apply_log_entry(...)` acquires `state.write()`, reduces `AuthorityState`, and
//!    **AFTER** mutating `state` (before returning) scans `active_sessions` and cancels
//!    every matching `(peer, scope)` token (and closes all connections on Root-Pen kick).
//! 3. Therefore:
//!    - If `apply_log_entry` runs before `state.read()`, the ACL check fails closed AND
//!      the token is discarded.
//!    - If `state.read()` runs before `apply_log_entry`, the token is already present in
//!      `active_sessions` when `apply_log_entry` runs, so it is GUARANTEED to be cancelled!
//!    - No concurrent kick can EVER race past registration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, DagError, Ed25519PublicKey, Ed25519SecretKey,
    EntryHash, EquivocationOutcome, GroupId, LogOp, RevocationAck, RevocationAckBody,
    SignedLogEntry, SubPenId,
};
use hogman_net::transport::{IrohPeerConnection, PeerConnection};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{RwLock, broadcast};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::{RegistryWatchConfig, ShareScope};
use crate::ssrf::IdentityScope;
use crate::{HostdError, Result};

/// ALPN for direct Owner->`hostd` LAN/QUIC signed Layer-0 log push (zero cloud kill-switch).
pub const ALPN_REVOCATION_PUSH: &[u8] = b"hogman-push/2";

/// Application QUIC close code used when closing a revoked peer's connection or stream.
pub const HOSTD_CLOSE_CODE_REVOKED: u32 = 0x484F_5301;

/// Application QUIC close code used when closing connections during an equivocation freeze.
pub const HOSTD_CLOSE_CODE_FROZEN: u32 = 0x484F_5302;

/// Maximum canonical CBOR payload size accepted in a direct push / gossip message (4 MiB).
pub const MAX_LOG_PUSH_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum concurrent unauthenticated `ALPN_REVOCATION_PUSH` streams accepted by `hostd`.
pub const MAX_CONCURRENT_REVOCATION_PUSHES: usize = 16;

/// Strict read/write timeout applied to `ALPN_REVOCATION_PUSH` streams (`5 s`).
pub const DEFAULT_LOG_PUSH_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Small initial buffer allocation cap for incremental framed reads (never pre-allocate 4 MiB).
const LOG_PUSH_INITIAL_BUF_CAP: usize = 4096;

/// Monotonic nonce for atomic temporary persistence files.
static PERSIST_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

const fn default_persisted_min_owner_epoch() -> u64 {
    1
}

/// Persisted Layer-0 authority log snapshot stored at `config.authority_log_path`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedAuthorityLog {
    pub entries_cbor_hex: Vec<String>,
    #[serde(default)]
    pub checkpoints_cbor_hex: BTreeMap<u64, String>,
    /// Pinned Genesis entry hash (`#4322 #1`, `#4324 #2b`) verified fail-closed on reload.
    #[serde(default)]
    pub pinned_genesis_hash: Option<EntryHash>,
    /// Pinned Genesis `pk_owner` (`#4322 #1`, `#4324 #2b`) verified fail-closed on reload.
    #[serde(default)]
    pub pinned_pk_owner: Option<Ed25519PublicKey>,
    /// Monotonic high-water `owner_epoch` floor (`>= 1`, never lowered, `#4324 #3`).
    #[serde(default = "default_persisted_min_owner_epoch")]
    pub min_owner_epoch: u64,
}

/// Loads a verified [`AuthorityState`], retained checkpoint blobs, and the effective
/// monotonic `min_owner_epoch` floor from disk, ALWAYS enforcing
/// `verify_genesis_and_epoch_pin(expected_genesis_hash, expected_genesis_pk_owner, effective_min_owner_epoch)`
/// and `from_spine_and_checkpoint_with_pin` fail-closed against fake-pen Genesis swaps
/// and retired-owner epoch downgrades (`#4324 #2b, #3`).
pub fn load_authority_log_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<(AuthorityState, BTreeMap<u64, CheckpointBlob>, u64)> {
    if min_owner_epoch < 1 {
        return Err(HostdError::Config(
            "min_owner_epoch must be >= 1".to_owned(),
        ));
    }
    if *expected_genesis_hash == EntryHash::ZERO {
        return Err(HostdError::Config(
            "expected_genesis_hash pin must be non-zero".to_owned(),
        ));
    }
    expected_genesis_pk_owner
        .validate()
        .map_err(|err| HostdError::Config(format!("invalid expected_genesis_pk_owner: {err}")))?;

    let raw = std::fs::read_to_string(path).map_err(|err| {
        HostdError::Config(format!(
            "failed to read authority log {}: {err}",
            path.display()
        ))
    })?;
    let persisted: PersistedAuthorityLog = serde_json::from_str(&raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse authority log {}: {err}",
            path.display()
        ))
    })?;

    if persisted.entries_cbor_hex.is_empty() {
        return Err(HostdError::Config(format!(
            "authority log {} is empty (missing Genesis entry)",
            path.display()
        )));
    }
    if persisted.min_owner_epoch < 1 {
        return Err(HostdError::Config(format!(
            "authority log {} has invalid min_owner_epoch 0",
            path.display()
        )));
    }
    match (persisted.pinned_genesis_hash, persisted.pinned_pk_owner) {
        (Some(hash), Some(pk)) => {
            if hash != *expected_genesis_hash || pk != *expected_genesis_pk_owner {
                return Err(HostdError::Forbidden(format!(
                    "authority log {} persisted Genesis pin does not match configured pin",
                    path.display()
                )));
            }
        }
        _ => {
            return Err(HostdError::Config(format!(
                "authority log {} is missing mandatory Genesis pin metadata",
                path.display()
            )));
        }
    }

    let effective_min_owner_epoch = min_owner_epoch.max(persisted.min_owner_epoch);

    let mut decoded_entries = Vec::with_capacity(persisted.entries_cbor_hex.len());
    for entry_hex in &persisted.entries_cbor_hex {
        let entry_bytes = hex::decode(entry_hex).map_err(|err| {
            HostdError::Config(format!("invalid authority log entry hex: {err}"))
        })?;
        decoded_entries.push(SignedLogEntry::from_canonical_cbor(&entry_bytes)?);
    }

    let mut checkpoints = BTreeMap::new();
    for (&seq, bhex) in &persisted.checkpoints_cbor_hex {
        let bbytes = hex::decode(bhex).map_err(|err| {
            HostdError::Config(format!("invalid checkpoint blob hex at seq {seq}: {err}"))
        })?;
        checkpoints.insert(seq, CheckpointBlob::from_canonical_cbor(&bbytes)?);
    }

    let is_contiguous = decoded_entries
        .iter()
        .enumerate()
        .all(|(idx, e)| e.body.seq == (idx as u64) + 1);

    let state = if is_contiguous {
        let mut iter = decoded_entries.into_iter();
        let genesis = iter.next().expect("checked non-empty");
        let mut state = AuthorityState::from_genesis(genesis)?;
        state.verify_genesis_and_epoch_pin(
            expected_genesis_hash,
            expected_genesis_pk_owner,
            1,
        )?;
        for entry in iter {
            let blob = checkpoints.get(&entry.body.seq).cloned();
            state.apply_entry(entry, blob)?;
        }
        state.verify_genesis_and_epoch_pin(
            expected_genesis_hash,
            expected_genesis_pk_owner,
            effective_min_owner_epoch,
        )?;
        state
    } else {
        // Compacted spine + checkpoint + tail layout: enforce Genesis pin and min_owner_epoch
        // directly inside `AuthorityState::from_spine_and_checkpoint_with_pin` (#4324 #3).
        let cp_idx = decoded_entries
            .iter()
            .enumerate()
            .skip(1)
            .rfind(|(_, e)| {
                matches!(e.body.op, LogOp::EmitCheckpoint(_))
                    && checkpoints.contains_key(&e.body.seq)
            })
            .map(|(idx, _)| idx)
            .ok_or_else(|| {
                HostdError::Config(format!(
                    "compacted authority log {} missing checkpoint entry/blob",
                    path.display()
                ))
            })?;
        let spine_entries = &decoded_entries[..cp_idx];
        let cp_entry = &decoded_entries[cp_idx];
        let cp_blob = checkpoints.get(&cp_entry.body.seq).ok_or_else(|| {
            HostdError::Config(format!(
                "missing checkpoint blob for seq {}",
                cp_entry.body.seq
            ))
        })?;
        let tail_entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = decoded_entries
            [cp_idx + 1..]
            .iter()
            .cloned()
            .map(|e| {
                let b = checkpoints.get(&e.body.seq).cloned();
                (e, b)
            })
            .collect();
        AuthorityState::from_spine_and_checkpoint_with_pin(
            spine_entries,
            Some(cp_entry),
            Some(cp_blob),
            expected_genesis_hash,
            expected_genesis_pk_owner,
            effective_min_owner_epoch,
            &tail_entries,
        )?
    };

    let observed_min_owner_epoch = effective_min_owner_epoch.max(state.owner_epoch());
    Ok((state, checkpoints, observed_min_owner_epoch))
}

/// Loads a verified [`AuthorityState`] and effective monotonic `min_owner_epoch` from `path`
/// under a mandatory `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin.
pub fn load_authority_state_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<(AuthorityState, u64)> {
    load_authority_log_from_file_with_pin(
        path,
        expected_genesis_hash,
        expected_genesis_pk_owner,
        min_owner_epoch,
    )
    .map(|(state, _, observed_min_owner_epoch)| (state, observed_min_owner_epoch))
}

/// Builds a serializable [`PersistedAuthorityLog`] snapshot from `state`, any retained
/// checkpoint blobs, and the monotonic `min_owner_epoch` high-water floor.
fn build_persisted_authority_log(
    state: &AuthorityState,
    extra_checkpoints: &BTreeMap<u64, CheckpointBlob>,
    min_owner_epoch: u64,
) -> Result<PersistedAuthorityLog> {
    let mut entries_cbor_hex = Vec::new();
    let mut checkpoints_cbor_hex = BTreeMap::new();
    let latest_cp = state.checkpoint();

    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        entries_cbor_hex.push(hex::encode(entry.to_canonical_cbor()?));
        if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
            let blob_opt = latest_cp
                .filter(|cp| cp.blob.seq == seq)
                .map(|cp| &cp.blob)
                .or_else(|| extra_checkpoints.get(&seq));
            if let Some(blob) = blob_opt {
                checkpoints_cbor_hex.insert(seq, hex::encode(blob.to_canonical_cbor()?));
            }
        }
    }

    Ok(PersistedAuthorityLog {
        entries_cbor_hex,
        checkpoints_cbor_hex,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: min_owner_epoch.max(state.owner_epoch()).max(1),
    })
}

/// Atomically persists a [`PersistedAuthorityLog`] via `write-temp + fsync + rename`
/// with strict `0600` file permissions on Unix.
pub fn save_authority_log_atomic(path: &Path, persisted: &PersistedAuthorityLog) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(persisted).map_err(|err| {
        HostdError::Protocol(format!("failed to serialize persisted authority log: {err}"))
    })?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("authority.log");
    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{base_name}.tmp.{}.{nonce}", std::process::id()));

    let write_res: std::io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(HostdError::Io(err));
    }
    Ok(())
}

/// Atomically writes `state` to `path` (`write-temp + fsync + rename`, `0600` on Unix).
pub fn save_authority_state_to_file(path: &Path, state: &AuthorityState) -> Result<()> {
    save_authority_state_with_min_epoch(path, state, state.owner_epoch().max(1))
}

/// Atomically writes `state` to `path` preserving an explicit monotonic `min_owner_epoch`
/// floor (`>= state.owner_epoch()`, `>= 1`).
pub fn save_authority_state_with_min_epoch(
    path: &Path,
    state: &AuthorityState,
    min_owner_epoch: u64,
) -> Result<()> {
    let persisted = build_persisted_authority_log(state, &BTreeMap::new(), min_owner_epoch)?;
    save_authority_log_atomic(path, &persisted)
}

/// Access scope enforced by [`AclController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AclScope {
    /// Root-Pen access (any active, non-revoked pen device).
    RootPen,
    /// Sub-Pen access (active pen device who is a member of `SubPenId`).
    SubPen(SubPenId),
}

impl From<&ShareScope> for AclScope {
    fn from(scope: &ShareScope) -> Self {
        match scope {
            ShareScope::RootPen => Self::RootPen,
            ShareScope::SubPen { subpen_id, .. } => Self::SubPen(*subpen_id),
        }
    }
}

impl From<AclScope> for IdentityScope {
    fn from(scope: AclScope) -> Self {
        match scope {
            AclScope::RootPen => Self::RootPen,
            AclScope::SubPen(id) => Self::SubPen(id),
        }
    }
}

/// Abstract handle allowing [`AclController`] to immediately terminate a peer's
/// active QUIC/`iroh` connection on Root-Pen kick or equivocation freeze.
pub trait ConnectionCloser: fmt::Debug + Send + Sync + 'static {
    fn close_connection(&self, error_code: u32, reason: &[u8]);
}

impl ConnectionCloser for IrohPeerConnection {
    fn close_connection(&self, error_code: u32, reason: &[u8]) {
        PeerConnection::close(self, error_code, reason);
    }
}

/// Entry stored for one registered active stream/session.
#[derive(Debug)]
struct RegisteredSession {
    token: CancellationToken,
    abort_handles: std::sync::Mutex<Vec<AbortHandle>>,
}

impl RegisteredSession {
    fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            abort_handles: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn cancel_and_abort(&self) {
        self.token.cancel();
        if let Ok(mut handles) = self.abort_handles.lock() {
            for h in handles.drain(..) {
                h.abort();
            }
        }
    }

    fn attach_abort(&self, handle: AbortHandle) {
        if self.token.is_cancelled() {
            handle.abort();
            return;
        }
        if let Ok(mut handles) = self.abort_handles.lock() {
            if self.token.is_cancelled() {
                handle.abort();
            } else {
                handles.retain(|h| !h.is_finished());
                handles.push(handle);
            }
        }
    }

    fn abort_handle_count(&self) -> usize {
        self.abort_handles.lock().map(|h| h.len()).unwrap_or(0)
    }
}

/// RAII guard for a pre-ACL registered `(peer, scope)` session.
///
/// Must be kept alive for the entire lifetime of the HTTP request, upgraded `wss://`
/// bidirectional copy task, or `ALPN_GAME` bridge. Dropping the guard cleans up the
/// registration automatically.
pub struct SessionCancellationGuard {
    controller: Arc<AclController>,
    peer: Ed25519PublicKey,
    scope: AclScope,
    session_id: u64,
    session: Arc<RegisteredSession>,
}

impl fmt::Debug for SessionCancellationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCancellationGuard")
            .field("peer", &hex::encode(self.peer.as_bytes()))
            .field("scope", &self.scope)
            .field("session_id", &self.session_id)
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl SessionCancellationGuard {
    /// Returns the `CancellationToken` cancelled immediately when this `(peer, scope)` is kicked.
    pub fn token(&self) -> CancellationToken {
        self.session.token.clone()
    }

    /// Returns `true` if this session has already been cancelled by a revocation.
    pub fn is_cancelled(&self) -> bool {
        self.session.token.is_cancelled()
    }

    /// Attaches an upstream request `AbortHandle` that will be aborted immediately if
    /// this session is kicked. Finished handles are pruned before insertion.
    pub fn attach_abort_handle(&self, handle: AbortHandle) {
        self.session.attach_abort(handle);
    }

    /// Returns the number of currently tracked `AbortHandle`s on this session.
    pub fn active_abort_handle_count(&self) -> usize {
        self.session.abort_handle_count()
    }

    /// Returns the authenticated peer public key bound to this session.
    pub const fn peer(&self) -> Ed25519PublicKey {
        self.peer
    }

    /// Returns the ACL scope bound to this session.
    pub const fn scope(&self) -> AclScope {
        self.scope
    }
}

impl Drop for SessionCancellationGuard {
    fn drop(&mut self) {
        self.controller
            .unregister_session(self.peer, self.scope, self.session_id);
    }
}

/// RAII guard for a registered peer connection (`iroh::Connection`), ensuring the
/// connection is immediately closed on Root-Pen kick and cleaned up on disconnect.
pub struct PeerConnectionGuard {
    controller: Arc<AclController>,
    peer: Ed25519PublicKey,
    conn_id: u64,
}

impl fmt::Debug for PeerConnectionGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConnectionGuard")
            .field("peer", &hex::encode(self.peer.as_bytes()))
            .field("conn_id", &self.conn_id)
            .finish()
    }
}

impl Drop for PeerConnectionGuard {
    fn drop(&mut self) {
        self.controller.unregister_connection(self.peer, self.conn_id);
    }
}

/// Outcome returned when applying one Layer-0 [`SignedLogEntry`] to [`AclController`].
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub seq: u64,
    pub entry_hash: EntryHash,
    pub root_kicked_peers: Vec<Ed25519PublicKey>,
    pub subpen_kicked_peers: Vec<(Ed25519PublicKey, SubPenId)>,
    pub pen_frozen: bool,
    pub self_revoked: bool,
    pub ack: Option<RevocationAck>,
}

struct AuthorityRuntimeState {
    state: AuthorityState,
    checkpoint_blobs: BTreeMap<u64, CheckpointBlob>,
}

/// Thread-safe Layer-0 authority & instant revocation controller for one pen.
pub struct AclController {
    group_id: GroupId,
    pinned_genesis_hash: EntryHash,
    pinned_pk_owner: Ed25519PublicKey,
    min_owner_epoch: AtomicU64,
    host_pubkey: Ed25519PublicKey,
    host_sk: Option<Ed25519SecretKey>,
    state: RwLock<AuthorityRuntimeState>,
    authority_log_path: Option<PathBuf>,
    persist_lock: tokio::sync::Mutex<()>,
    sessions: DashMap<(Ed25519PublicKey, AclScope), DashMap<u64, Arc<RegisteredSession>>>,
    connections: DashMap<Ed25519PublicKey, DashMap<u64, Arc<dyn ConnectionCloser>>>,
    next_id: AtomicU64,
    self_revoked: AtomicBool,
    self_revoked_cancel: CancellationToken,
    latest_ack: std::sync::RwLock<Option<RevocationAck>>,
    ack_tx: broadcast::Sender<RevocationAck>,
}

impl fmt::Debug for AclController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclController")
            .field("group_id", &self.group_id)
            .field("min_owner_epoch", &self.min_owner_epoch())
            .field("host_pubkey", &hex::encode(self.host_pubkey.as_bytes()))
            .field("authority_log_path", &self.authority_log_path)
            .field("self_revoked", &self.is_self_revoked())
            .field("active_session_buckets", &self.sessions.len())
            .field("active_connection_peers", &self.connections.len())
            .finish()
    }
}

impl AclController {
    /// Creates a new [`AclController`] initialized with a verified [`AuthorityState`].
    ///
    /// Pass `host_sk = Some(sk)` so the controller automatically emits signed
    /// [`RevocationAck`] receipts on every applied log update.
    pub fn new(
        state: AuthorityState,
        host_pubkey: Ed25519PublicKey,
        host_sk: Option<Ed25519SecretKey>,
    ) -> Result<Arc<Self>> {
        Self::with_persistence_path(state, host_pubkey, host_sk, None)
    }

    /// Creates a new [`AclController`] with an optional durable `authority_log_path`,
    /// pinning `state`'s Genesis `(genesis_hash, genesis_pk_owner, owner_epoch)` (and
    /// verifying against any existing persisted log at `authority_log_path` fail-closed).
    pub fn with_persistence_path(
        state: AuthorityState,
        host_pubkey: Ed25519PublicKey,
        host_sk: Option<Ed25519SecretKey>,
        authority_log_path: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let pinned_genesis_hash = state.genesis_hash();
        let pinned_pk_owner = state.genesis_pk_owner();
        let min_owner_epoch = state.owner_epoch().max(1);
        Self::with_pin_and_persistence(
            state,
            host_pubkey,
            host_sk,
            pinned_genesis_hash,
            pinned_pk_owner,
            min_owner_epoch,
            authority_log_path,
        )
    }

    /// Creates a new [`AclController`] enforcing an explicit mandatory Genesis pin
    /// `(pinned_genesis_hash, pinned_pk_owner)` and monotonic `min_owner_epoch` floor
    /// (`#4324 #2b, #3`), plus optional durable `authority_log_path` persistence.
    ///
    /// When `authority_log_path` exists on disk, it is loaded and verified fail-closed
    /// under the same pin so a persisted higher `min_owner_epoch` can NEVER be lowered.
    pub fn with_pin_and_persistence(
        state: AuthorityState,
        host_pubkey: Ed25519PublicKey,
        host_sk: Option<Ed25519SecretKey>,
        pinned_genesis_hash: EntryHash,
        pinned_pk_owner: Ed25519PublicKey,
        min_owner_epoch: u64,
        authority_log_path: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        if min_owner_epoch < 1 {
            return Err(HostdError::Config(
                "min_owner_epoch must be >= 1".to_owned(),
            ));
        }
        if let Some(ref sk) = host_sk
            && sk.public_key() != host_pubkey
        {
            return Err(HostdError::Config(
                "host signing key does not match host_pubkey".to_owned(),
            ));
        }

        let mut effective_min_owner_epoch = min_owner_epoch;
        let mut checkpoint_blobs = BTreeMap::new();
        if let Some(ref path) = authority_log_path
            && path.exists()
        {
            let (_, disk_cps, disk_min_epoch) = load_authority_log_from_file_with_pin(
                path,
                &pinned_genesis_hash,
                &pinned_pk_owner,
                effective_min_owner_epoch,
            )?;
            effective_min_owner_epoch = effective_min_owner_epoch.max(disk_min_epoch);
            for (seq, blob) in disk_cps {
                if state
                    .entry(seq)
                    .is_some_and(|e| matches!(e.body.op, LogOp::EmitCheckpoint(_)))
                {
                    checkpoint_blobs.insert(seq, blob);
                }
            }
        }

        // Enforce mandatory Genesis pin AND monotonic min_owner_epoch fail-closed!
        state.verify_genesis_and_epoch_pin(
            &pinned_genesis_hash,
            &pinned_pk_owner,
            effective_min_owner_epoch,
        )?;

        if let Some(cp) = state.checkpoint() {
            checkpoint_blobs.insert(cp.blob.seq, cp.blob.clone());
        }

        let group_id = state.group_id();
        let initial_min_owner_epoch = effective_min_owner_epoch.max(state.owner_epoch());
        let initial_self_revoked = state.revoked_pubkeys().contains(&host_pubkey);
        let self_revoked_cancel = CancellationToken::new();
        if initial_self_revoked {
            self_revoked_cancel.cancel();
        }
        let (ack_tx, _) = broadcast::channel(64);

        Ok(Arc::new(Self {
            group_id,
            pinned_genesis_hash,
            pinned_pk_owner,
            min_owner_epoch: AtomicU64::new(initial_min_owner_epoch),
            host_pubkey,
            host_sk,
            state: RwLock::new(AuthorityRuntimeState {
                state,
                checkpoint_blobs,
            }),
            authority_log_path,
            persist_lock: tokio::sync::Mutex::new(()),
            sessions: DashMap::new(),
            connections: DashMap::new(),
            next_id: AtomicU64::new(1),
            self_revoked: AtomicBool::new(initial_self_revoked),
            self_revoked_cancel,
            latest_ack: std::sync::RwLock::new(None),
            ack_tx,
        }))
    }

    /// Returns the configured durable persistence path, if any.
    pub fn authority_log_path(&self) -> Option<&Path> {
        self.authority_log_path.as_deref()
    }

    /// Returns this pen's `GroupId`.
    pub const fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Returns this pen's pinned Genesis entry hash (`#4322 #1`, `#4324 #2b`).
    pub const fn pinned_genesis_hash(&self) -> EntryHash {
        self.pinned_genesis_hash
    }

    /// Returns this pen's pinned Genesis `pk_owner` (`#4322 #1`, `#4324 #2b`).
    pub const fn pinned_pk_owner(&self) -> Ed25519PublicKey {
        self.pinned_pk_owner
    }

    /// Returns this controller's monotonic `min_owner_epoch` high-water floor (`>= 1`).
    pub fn min_owner_epoch(&self) -> u64 {
        self.min_owner_epoch.load(Ordering::Acquire)
    }

    /// Verifies that the current `AuthorityState` matches the pinned
    /// `(pinned_genesis_hash, pinned_pk_owner)` AND monotonic `min_owner_epoch`.
    pub async fn verify_pinned_state(&self) -> Result<()> {
        let runtime = self.state.read().await;
        runtime.state.verify_genesis_and_epoch_pin(
            &self.pinned_genesis_hash,
            &self.pinned_pk_owner,
            self.min_owner_epoch(),
        )?;
        Ok(())
    }

    /// Verifies that the current `AuthorityState` matches an expected
    /// `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin.
    pub async fn verify_genesis_and_epoch_pin(
        &self,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
    ) -> Result<()> {
        let runtime = self.state.read().await;
        runtime.state.verify_genesis_and_epoch_pin(
            expected_genesis_hash,
            expected_genesis_pk_owner,
            min_owner_epoch.max(self.min_owner_epoch()),
        )?;
        Ok(())
    }

    /// Verifies that a remote `seq = 1` Genesis entry matches this pen's pinned
    /// `(genesis_hash, genesis_pk_owner)` before accepting any synced entries (`#4324 #2b`).
    pub fn verify_genesis_entry_matches_pin(&self, genesis_entry: &SignedLogEntry) -> Result<()> {
        let candidate = AuthorityState::from_genesis(genesis_entry.clone())?;
        if candidate.group_id() != self.group_id {
            return Err(HostdError::Forbidden(
                "synced Genesis group_id does not match hosted pen".to_owned(),
            ));
        }
        candidate.verify_genesis_and_epoch_pin(
            &self.pinned_genesis_hash,
            &self.pinned_pk_owner,
            1,
        )?;
        Ok(())
    }

    /// Returns `true` iff `peer` is a known non-revoked active device, active `pk_owner`,
    /// or active `pk_recovery` in this pen's Layer-0 `AuthorityState`.
    ///
    /// Used to reject unknown peers BEFORE consuming a global `ALPN_REVOCATION_PUSH`
    /// semaphore permit (`#4322` Low).
    pub async fn is_known_push_peer(&self, peer: &Ed25519PublicKey) -> bool {
        let runtime = self.state.read().await;
        let state = &runtime.state;
        if state.revoked_pubkeys().contains(peer) {
            return false;
        }
        state.active_devices().contains_key(peer)
            || *peer == state.pk_owner()
            || *peer == state.pk_recovery()
    }

    /// Returns the current applied Layer-0 `(head_seq, head_hash)`.
    pub async fn head_seq_and_hash(&self) -> (u64, EntryHash) {
        let runtime = self.state.read().await;
        (runtime.state.head_seq(), runtime.state.head_hash())
    }

    /// Returns this host's Ed25519 public key.
    pub const fn host_pubkey(&self) -> Ed25519PublicKey {
        self.host_pubkey
    }

    /// Returns `true` if this `hostd` itself has been revoked into Quarantined state.
    pub fn is_self_revoked(&self) -> bool {
        self.self_revoked.load(Ordering::Acquire)
    }

    /// Returns a token cancelled immediately if this host itself is revoked.
    pub fn self_revoked_token(&self) -> CancellationToken {
        self.self_revoked_cancel.clone()
    }

    /// Subscribes to signed [`RevocationAck`] receipts emitted after applying log entries.
    pub fn subscribe_acks(&self) -> broadcast::Receiver<RevocationAck> {
        self.ack_tx.subscribe()
    }

    /// Returns the most recently signed [`RevocationAck`], if any.
    pub fn latest_ack(&self) -> Option<RevocationAck> {
        self.latest_ack.read().expect("poisoned").clone()
    }

    /// Returns the current applied Layer-0 head `seq`.
    pub async fn head_seq(&self) -> u64 {
        self.state.read().await.state.head_seq()
    }

    /// Returns whether the pen is currently frozen due to active-epoch equivocation.
    pub async fn is_frozen(&self) -> bool {
        self.state.read().await.state.is_frozen()
    }

    /// Checks whether `peer` is currently authorized for `scope` against `AuthorityState`.
    fn check_peer_scope_locked(
        &self,
        state: &AuthorityState,
        peer: &Ed25519PublicKey,
        scope: AclScope,
    ) -> Result<()> {
        if self.is_self_revoked() {
            return Err(HostdError::Forbidden(
                "hostd is quarantined (self revoked)".to_owned(),
            ));
        }
        if state.is_frozen() {
            return Err(HostdError::Forbidden(
                "pen is frozen due to active-epoch equivocation".to_owned(),
            ));
        }
        if state.revoked_pubkeys().contains(peer) {
            return Err(HostdError::Forbidden("peer key has been revoked".to_owned()));
        }
        let Some(dev) = state.active_devices().get(peer) else {
            return Err(HostdError::Forbidden(
                "peer is not an active device in this pen".to_owned(),
            ));
        };
        if dev.key_alg < state.min_sig_alg() {
            return Err(HostdError::Forbidden(
                "peer key_alg is below pen min_sig_alg floor".to_owned(),
            ));
        }
        if let AclScope::SubPen(subpen_id) = scope {
            let is_member = state
                .subpen_members()
                .get(&subpen_id)
                .is_some_and(|members| members.contains(peer));
            if !is_member {
                return Err(HostdError::Forbidden(format!(
                    "peer is not a member of sub-pen {}",
                    hex::encode(subpen_id.as_bytes())
                )));
            }
        }
        Ok(())
    }

    /// Registers a per-`(peer, scope)` `CancellationToken` **BEFORE** checking ACL so a
    /// concurrent kick can never race past registration.
    pub async fn register_and_authorize(
        self: &Arc<Self>,
        peer: Ed25519PublicKey,
        scope: AclScope,
    ) -> Result<SessionCancellationGuard> {
        let session_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let session = Arc::new(RegisteredSession::new());

        // Step 1: Register token BEFORE reading AuthorityState!
        let bucket = self.sessions.entry((peer, scope)).or_default();
        bucket.insert(session_id, Arc::clone(&session));
        drop(bucket);

        // Step 2: Acquire read lock and verify ACL.
        let auth_result = {
            let runtime = self.state.read().await;
            self.check_peer_scope_locked(&runtime.state, &peer, scope)
        };

        // Step 3: Fail closed if ACL denied OR if a concurrent kick already fired!
        if let Err(err) = auth_result {
            session.cancel_and_abort();
            self.unregister_session(peer, scope, session_id);
            return Err(err);
        }
        if session.token.is_cancelled() {
            self.unregister_session(peer, scope, session_id);
            return Err(HostdError::Forbidden(
                "peer was concurrently revoked during authorization".to_owned(),
            ));
        }

        Ok(SessionCancellationGuard {
            controller: Arc::clone(self),
            peer,
            scope,
            session_id,
            session,
        })
    }

    /// Registers an incoming peer `iroh::Connection` **BEFORE** checking Root-Pen ACL so
    /// a concurrent Root-Pen kick always closes the connection cleanly.
    pub async fn register_and_authorize_connection(
        self: &Arc<Self>,
        peer: Ed25519PublicKey,
        closer: Arc<dyn ConnectionCloser>,
    ) -> Result<PeerConnectionGuard> {
        let conn_id = self.next_id.fetch_add(1, Ordering::Relaxed);

        // Step 1: Register connection handle BEFORE reading AuthorityState!
        let bucket = self.connections.entry(peer).or_default();
        bucket.insert(conn_id, Arc::clone(&closer));
        drop(bucket);

        // Step 2: Check Root-Pen authorization.
        let auth_result = {
            let runtime = self.state.read().await;
            self.check_peer_scope_locked(&runtime.state, &peer, AclScope::RootPen)
        };

        if let Err(err) = auth_result {
            self.unregister_connection(peer, conn_id);
            closer.close_connection(HOSTD_CLOSE_CODE_REVOKED, b"unauthorized peer");
            return Err(err);
        }

        Ok(PeerConnectionGuard {
            controller: Arc::clone(self),
            peer,
            conn_id,
        })
    }

    fn unregister_session(&self, peer: Ed25519PublicKey, scope: AclScope, session_id: u64) {
        if let Some(bucket) = self.sessions.get(&(peer, scope)) {
            bucket.remove(&session_id);
            let is_empty = bucket.is_empty();
            drop(bucket);
            if is_empty {
                self.sessions
                    .remove_if(&(peer, scope), |_, map| map.is_empty());
            }
        }
    }

    fn unregister_connection(&self, peer: Ed25519PublicKey, conn_id: u64) {
        if let Some(bucket) = self.connections.get(&peer) {
            bucket.remove(&conn_id);
            let is_empty = bucket.is_empty();
            drop(bucket);
            if is_empty {
                self.connections.remove_if(&peer, |_, map| map.is_empty());
            }
        }
    }

    /// Atomically persists the latest reduced Layer-0 log to `authority_log_path` if configured.
    ///
    /// Serialized behind `persist_lock` and snapshots live state while holding `persist_lock`,
    /// guaranteeing monotonic disk durability (`write-temp + fsync + rename`, `0600` on Unix).
    async fn persist_current_state_if_configured(&self) -> Result<()> {
        let Some(ref path) = self.authority_log_path else {
            return Ok(());
        };
        let _persist_guard = self.persist_lock.lock().await;
        let persisted = {
            let runtime = self.state.read().await;
            build_persisted_authority_log(
                &runtime.state,
                &runtime.checkpoint_blobs,
                self.min_owner_epoch(),
            )?
        };
        let target_path = path.clone();
        tokio::task::spawn_blocking(move || save_authority_log_atomic(&target_path, &persisted))
            .await
            .map_err(|err| HostdError::Io(std::io::Error::other(err)))??;
        Ok(())
    }

    /// Applies one verified Layer-0 [`SignedLogEntry`], immediately enforces any resulting
    /// Sub-Pen kicks, Root-Pen kicks, or active-epoch equivocation freeze, atomically persists
    /// to `authority_log_path` (if configured), and emits a signed [`RevocationAck`] receipt.
    pub async fn apply_log_entry(
        &self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<ApplyOutcome> {
        self.apply_log_entry_inner(entry, checkpoint_blob, false)
            .await?
            .ok_or_else(|| HostdError::Protocol("unexpected skipped entry".to_owned()))
    }

    async fn apply_log_entry_inner(
        &self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
        skip_existing_or_retired: bool,
    ) -> Result<Option<ApplyOutcome>> {
        let (
            seq,
            entry_hash,
            owner_epoch,
            root_kicked_peers,
            subpen_kicked_peers,
            became_frozen,
            is_frozen_now,
            self_revoked_now,
        ) = {
            let mut runtime = self.state.write().await;
            let state = &mut runtime.state;
            let prev_frozen = state.is_frozen();

            // When called from `ingest_log_batch` (SSE watch, direct push, or peer gossip),
            // fold the `seq <= head_seq` check inside the SINGLE `state.write()` critical
            // section so concurrent streams never race or abort valid trailing entries.
            if skip_existing_or_retired && entry.body.seq <= state.head_seq() {
                let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
                let is_duplicate_rotate = is_rotate_owner
                    && entry.body.owner_epoch == state.owner_epoch()
                    && entry
                        .entry_hash()
                        .ok()
                        .is_some_and(|h| state.entry_hash(entry.body.seq) == Some(h));

                if !is_rotate_owner || is_duplicate_rotate {
                    let conflict = state.observe_conflicting_entry(&entry);
                    let froze_now = !prev_frozen && state.is_frozen();
                    match conflict {
                        Ok(EquivocationOutcome::Identical)
                        | Ok(EquivocationOutcome::IgnoredRetiredEpoch { .. }) => {
                            return Ok(None);
                        }
                        Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) => {
                            drop(runtime);
                            warn!(
                                owner_epoch,
                                seq, "equivocation proven via gossip/push; freezing pen"
                            );
                            self.cancel_all_sessions_and_connections(
                                HOSTD_CLOSE_CODE_FROZEN,
                                b"pen frozen due to equivocation",
                            );
                            return Err(HostdError::Dag(DagError::Equivocation {
                                owner_epoch,
                                seq,
                            }));
                        }
                        Err(err) => {
                            let should_cancel =
                                matches!(err, DagError::Equivocation { .. }) || froze_now;
                            drop(runtime);
                            if should_cancel {
                                warn!(
                                    %err,
                                    "equivocation detected while inspecting entry; terminating all active peer sessions"
                                );
                                self.cancel_all_sessions_and_connections(
                                    HOSTD_CLOSE_CODE_FROZEN,
                                    b"pen frozen due to equivocation",
                                );
                            }
                            return Err(HostdError::Dag(err));
                        }
                    }
                }
            }

            let current_min_epoch = self.min_owner_epoch();
            if entry.body.seq > state.head_seq() && entry.body.owner_epoch < current_min_epoch {
                return Err(HostdError::Dag(DagError::RollbackRejected(format!(
                    "entry owner_epoch {} is below pinned min_owner_epoch {}",
                    entry.body.owner_epoch, current_min_epoch
                ))));
            }

            // Snapshot authorized peers and Sub-Pen memberships prior to reduction.
            let prev_active: BTreeSet<Ed25519PublicKey> = state
                .active_devices()
                .iter()
                .filter(|(_, rec)| rec.key_alg >= state.min_sig_alg())
                .map(|(pk, _)| *pk)
                .collect();
            let prev_subpens: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>> =
                state.subpen_members().clone();

            let blob_to_store = checkpoint_blob.clone();
            let entry_hash = match state.apply_entry(entry, checkpoint_blob) {
                Ok(h) => h,
                Err(err) => {
                    let should_cancel = matches!(err, DagError::Equivocation { .. })
                        || (!prev_frozen && state.is_frozen());
                    drop(runtime);
                    if should_cancel {
                        warn!(
                            %err,
                            "active-epoch equivocation detected in apply_log_entry; terminating all active peer sessions"
                        );
                        self.cancel_all_sessions_and_connections(
                            HOSTD_CLOSE_CODE_FROZEN,
                            b"pen frozen due to equivocation",
                        );
                    }
                    return Err(HostdError::Dag(err));
                }
            };

            let post_active: BTreeSet<Ed25519PublicKey> = state
                .active_devices()
                .iter()
                .filter(|(_, rec)| rec.key_alg >= state.min_sig_alg())
                .map(|(pk, _)| *pk)
                .collect();

            // 1. Peers removed from Root-Pen active devices (RevokeDevice, Relink old key,
            //    RotateOwner rollback, or RaiseAlgFloor).
            let root_kicked: Vec<Ed25519PublicKey> =
                prev_active.difference(&post_active).copied().collect();
            let root_kicked_set: BTreeSet<Ed25519PublicKey> = root_kicked.iter().copied().collect();

            // 2. Peers removed from a specific Sub-Pen while remaining active in Root-Pen.
            let mut subpen_kicked = Vec::new();
            for (subpen_id, prev_members) in &prev_subpens {
                let post_members = state.subpen_members().get(subpen_id);
                for peer in prev_members {
                    if root_kicked_set.contains(peer) {
                        continue; // Already getting full Root-Pen kick!
                    }
                    let still_member = post_members.is_some_and(|set| set.contains(peer));
                    if !still_member {
                        subpen_kicked.push((*peer, *subpen_id));
                    }
                }
            }

            let head_seq = state.head_seq();
            let owner_epoch = state.owner_epoch();
            let next_min_epoch = self
                .min_owner_epoch
                .fetch_max(owner_epoch, Ordering::AcqRel)
                .max(owner_epoch);
            state.verify_genesis_and_epoch_pin(
                &self.pinned_genesis_hash,
                &self.pinned_pk_owner,
                next_min_epoch,
            )?;
            let is_frozen_now = state.is_frozen();
            let became_frozen = !prev_frozen && is_frozen_now;
            let self_revoked_now = state.revoked_pubkeys().contains(&self.host_pubkey)
                || !state.active_devices().contains_key(&self.host_pubkey);

            let valid_cp_seqs: BTreeSet<u64> = (1..=head_seq)
                .filter(|&s| {
                    state
                        .entry(s)
                        .is_some_and(|e| matches!(e.body.op, LogOp::EmitCheckpoint(_)))
                })
                .collect();
            let latest_cp = state.checkpoint().map(|cp| (cp.blob.seq, cp.blob.clone()));

            runtime
                .checkpoint_blobs
                .retain(|s, _| valid_cp_seqs.contains(s));
            if let Some(blob) = blob_to_store
                && valid_cp_seqs.contains(&head_seq)
            {
                runtime.checkpoint_blobs.insert(head_seq, blob);
            }
            if let Some((cp_seq, cp_blob)) = latest_cp {
                runtime.checkpoint_blobs.insert(cp_seq, cp_blob);
            }

            (
                head_seq,
                entry_hash,
                owner_epoch,
                root_kicked,
                subpen_kicked,
                became_frozen,
                is_frozen_now,
                self_revoked_now,
            )
        };
        // Write lock dropped — NOW execute immediate cancellations and connection closes.
        // Because any concurrent register_and_authorize either saw the post-mutation state
        // or already registered its token before we acquired the write lock, cancelling now
        // is guaranteed race-free!

        for peer in &root_kicked_peers {
            self.enforce_root_pen_kick(peer);
        }

        for (peer, subpen_id) in &subpen_kicked_peers {
            self.enforce_subpen_kick(peer, *subpen_id);
        }

        if became_frozen {
            warn!(seq, "pen frozen by equivocation; terminating all active peer sessions");
            self.cancel_all_sessions_and_connections(
                HOSTD_CLOSE_CODE_FROZEN,
                b"pen frozen due to equivocation",
            );
        }

        if self_revoked_now && !self.self_revoked.swap(true, Ordering::AcqRel) {
            warn!(seq, "hostd itself was revoked; entering quarantined state");
            self.self_revoked_cancel.cancel();
            self.cancel_all_sessions_and_connections(
                HOSTD_CLOSE_CODE_REVOKED,
                b"host quarantined",
            );
        }

        // Atomically persist updated log (write-temp + fsync + rename, 0600 on Unix)
        // BEFORE signing and emitting RevocationAck!
        self.persist_current_state_if_configured().await?;

        let ack = self.sign_and_publish_ack(owner_epoch, seq, entry_hash)?;

        Ok(Some(ApplyOutcome {
            seq,
            entry_hash,
            root_kicked_peers,
            subpen_kicked_peers,
            pen_frozen: is_frozen_now,
            self_revoked: self_revoked_now,
            ack,
        }))
    }

    /// Immediately cancels ALL active sessions for `(peer, SubPen(subpen_id))` ONLY.
    /// Does NOT touch Root-Pen streams, other Sub-Pens, or the peer's `iroh::Connection`.
    fn enforce_subpen_kick(&self, peer: &Ed25519PublicKey, subpen_id: SubPenId) {
        let key = (*peer, AclScope::SubPen(subpen_id));
        let mut cancelled_count = 0usize;
        if let Some(bucket) = self.sessions.get(&key) {
            for entry in bucket.iter() {
                entry.value().cancel_and_abort();
                cancelled_count += 1;
            }
        }
        info!(
            peer = %hex::encode(peer.as_bytes()),
            subpen = %hex::encode(subpen_id.as_bytes()),
            cancelled_count,
            "enforced instant Sub-Pen kick"
        );
    }

    /// Immediately cancels ALL active sessions for `peer` (Root-Pen + ALL Sub-Pens)
    /// AND closes EVERY active `iroh::Connection` held by `peer`.
    fn enforce_root_pen_kick(&self, peer: &Ed25519PublicKey) {
        let mut cancelled_sessions = 0usize;
        let matching_keys: Vec<(Ed25519PublicKey, AclScope)> = self
            .sessions
            .iter()
            .filter(|entry| entry.key().0 == *peer)
            .map(|entry| *entry.key())
            .collect();

        for key in matching_keys {
            if let Some(bucket) = self.sessions.get(&key) {
                for entry in bucket.iter() {
                    entry.value().cancel_and_abort();
                    cancelled_sessions += 1;
                }
            }
        }

        let mut closed_conns = 0usize;
        if let Some(conn_bucket) = self.connections.get(peer) {
            for entry in conn_bucket.iter() {
                entry
                    .value()
                    .close_connection(HOSTD_CLOSE_CODE_REVOKED, b"peer revoked from pen");
                closed_conns += 1;
            }
        }

        info!(
            peer = %hex::encode(peer.as_bytes()),
            cancelled_sessions,
            closed_conns,
            "enforced instant Root-Pen kick"
        );
    }

    fn cancel_all_sessions_and_connections(&self, close_code: u32, reason: &[u8]) {
        for bucket in self.sessions.iter() {
            for entry in bucket.value().iter() {
                entry.value().cancel_and_abort();
            }
        }
        for bucket in self.connections.iter() {
            for entry in bucket.value().iter() {
                entry.value().close_connection(close_code, reason);
            }
        }
    }

    /// Signs and broadcasts an out-of-log [`RevocationAck`] if a host signing key is configured.
    fn sign_and_publish_ack(
        &self,
        owner_epoch: u64,
        acked_seq: u64,
        acked_entry_hash: EntryHash,
    ) -> Result<Option<RevocationAck>> {
        let Some(ref host_sk) = self.host_sk else {
            return Ok(None);
        };
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let body = RevocationAckBody {
            group_id: self.group_id,
            host_pubkey: self.host_pubkey,
            owner_epoch,
            acked_seq,
            acked_entry_hash,
            timestamp_unix,
        };
        let ack = body.sign(host_sk)?;
        *self.latest_ack.write().expect("poisoned") = Some(ack.clone());
        let _ = self.ack_tx.send(ack.clone());
        Ok(Some(ack))
    }

    /// Local-first ingestion of a batch of self-verifying Layer-0 entries received via
    /// **direct Owner->`hostd` push** or **peer gossip**.
    ///
    /// - Entries at `seq > head_seq` or `LogOp::RotateOwner` are applied cleanly.
    /// - Entries at `seq <= head_seq` are checked for equivocation: identical or retired-epoch
    ///   entries are safely skipped; proven active-epoch `pk_owner` equivocation freezes the pen!
    /// - Returns the applied outcomes plus the latest signed [`RevocationAck`].
    pub async fn ingest_log_batch(
        &self,
        items: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> Result<(Vec<ApplyOutcome>, Option<RevocationAck>)> {
        let mut outcomes = Vec::new();
        for (entry, blob) in items {
            if let Some(res) = self.apply_log_entry_inner(entry, blob, true).await? {
                outcomes.push(res);
            }
        }

        let ack = if let Some(last) = outcomes.last().and_then(|o| o.ack.clone()) {
            Some(last)
        } else {
            let runtime = self.state.read().await;
            self.sign_and_publish_ack(
                runtime.state.owner_epoch(),
                runtime.state.head_seq(),
                runtime.state.head_hash(),
            )?
        };

        Ok((outcomes, ack))
    }

    /// Convenience wrapper for automatic peer gossip ingestion of raw canonical CBOR
    /// `SignedLogEntry` blobs presented by any connecting peer.
    ///
    /// Never trusts the peer: every entry is cryptographically verified against the
    /// Layer-0 hash chain. Invalid/forged gossip is rejected without mutating valid state.
    pub async fn ingest_peer_gossip_cbor(&self, raw_entries: &[Vec<u8>]) -> Result<usize> {
        let mut decoded = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            if raw.len() > MAX_LOG_PUSH_FRAME_BYTES {
                return Err(HostdError::Protocol(
                    "gossip entry exceeds maximum frame size".to_owned(),
                ));
            }
            let entry = SignedLogEntry::from_canonical_cbor(raw)?;
            decoded.push((entry, None));
        }
        let (outcomes, _) = self.ingest_log_batch(decoded).await?;
        Ok(outcomes.len())
    }
}

/// Wire envelope for direct Owner->`hostd` LAN/QUIC signed log push (`ALPN_REVOCATION_PUSH`).
///
/// Framed over any bidirectional stream as:
/// `[u32_be payload_len][JSON LogPushRequest]` -> `[u32_be reply_len][JSON LogPushResponse]`.
/// Inside the JSON envelope, entries and `RevocationAck` are carried as hex-encoded canonical
/// RFC 8949 CBOR so cryptographic verification operates strictly on exact canonical CBOR bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogPushRequest {
    pub entries: Vec<LogPushItem>,
}

/// Single entry + optional out-of-line checkpoint blob inside [`LogPushRequest`] or watch stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogPushItem {
    pub entry_cbor_hex: String,
    #[serde(default)]
    pub checkpoint_blob_cbor_hex: Option<String>,
}

/// Response to a direct Owner->`hostd` signed log push carrying the signed [`RevocationAck`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogPushResponse {
    pub applied_count: usize,
    pub head_seq: u64,
    pub revocation_ack_cbor_hex: Option<String>,
}

impl LogPushItem {
    /// Encodes a `(SignedLogEntry, Option<CheckpointBlob>)` into canonical CBOR hex.
    pub fn from_entry(
        entry: &SignedLogEntry,
        checkpoint_blob: Option<&CheckpointBlob>,
    ) -> Result<Self> {
        let entry_cbor_hex = hex::encode(entry.to_canonical_cbor()?);
        let checkpoint_blob_cbor_hex = match checkpoint_blob {
            Some(b) => Some(hex::encode(b.to_canonical_cbor()?)),
            None => None,
        };
        Ok(Self {
            entry_cbor_hex,
            checkpoint_blob_cbor_hex,
        })
    }

    /// Decodes canonical CBOR bytes from hex.
    pub fn decode(&self) -> Result<(SignedLogEntry, Option<CheckpointBlob>)> {
        let raw_entry = hex::decode(&self.entry_cbor_hex)
            .map_err(|err| HostdError::Protocol(format!("invalid entry_cbor_hex: {err}")))?;
        let entry = SignedLogEntry::from_canonical_cbor(&raw_entry)?;
        let blob = match &self.checkpoint_blob_cbor_hex {
            Some(h) => {
                let raw_blob = hex::decode(h).map_err(|err| {
                    HostdError::Protocol(format!("invalid checkpoint_blob_cbor_hex: {err}"))
                })?;
                Some(CheckpointBlob::from_canonical_cbor(&raw_blob)?)
            }
            None => None,
        };
        Ok((entry, blob))
    }
}

/// Reads a `[u32_be frame_len][payload]` frame incrementally into `buf` with a strict
/// read timeout and small initial capacity (`frame_len.min(4096)`), preventing
/// unauthenticated 4 MiB pre-allocation DoS on stalled streams.
pub async fn read_bounded_frame_into<R>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
    read_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    tokio::time::timeout(read_timeout, async {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > max_len {
            return Err(HostdError::Protocol(format!(
                "invalid direct log push frame length {frame_len}"
            )));
        }

        buf.clear();
        buf.reserve(frame_len.min(LOG_PUSH_INITIAL_BUF_CAP));
        let mut limited = reader.take(frame_len as u64);
        limited.read_to_end(buf).await?;
        if buf.len() != frame_len {
            return Err(HostdError::Protocol(format!(
                "truncated direct log push frame: expected {frame_len} bytes, got {}",
                buf.len()
            )));
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        HostdError::Protocol(format!(
            "direct log push read timed out after {} ms",
            read_timeout.as_millis()
        ))
    })?
}

/// Handles one direct Owner->`hostd` signed log push stream (LAN or QUIC `ALPN_REVOCATION_PUSH`)
/// with a strict [`DEFAULT_LOG_PUSH_READ_TIMEOUT`] (`5 s`) read timeout and bounded incremental
/// buffering, applying self-verifying entries and writing back a signed [`RevocationAck`].
pub async fn handle_direct_log_push_stream<S>(acl: &AclController, stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_direct_log_push_stream_with_timeout(acl, stream, DEFAULT_LOG_PUSH_READ_TIMEOUT).await
}

/// Same as [`handle_direct_log_push_stream`] with a caller-specified read/write timeout.
pub async fn handle_direct_log_push_stream_with_timeout<S>(
    acl: &AclController,
    mut stream: S,
    read_timeout: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut payload = Vec::new();
    read_bounded_frame_into(&mut stream, &mut payload, MAX_LOG_PUSH_FRAME_BYTES, read_timeout)
        .await?;

    let req: LogPushRequest = serde_json::from_slice(&payload)
        .map_err(|err| HostdError::Protocol(format!("invalid LogPushRequest JSON: {err}")))?;

    let mut decoded = Vec::with_capacity(req.entries.len());
    for item in &req.entries {
        decoded.push(item.decode()?);
    }

    let (outcomes, ack) = acl.ingest_log_batch(decoded).await?;
    let revocation_ack_cbor_hex = match ack {
        Some(ref a) => Some(hex::encode(a.to_canonical_cbor()?)),
        None => None,
    };

    let resp = LogPushResponse {
        applied_count: outcomes.len(),
        head_seq: acl.head_seq().await,
        revocation_ack_cbor_hex,
    };
    let resp_bytes = serde_json::to_vec(&resp)
        .map_err(|err| HostdError::Protocol(format!("failed to encode LogPushResponse: {err}")))?;
    let resp_len = u32::try_from(resp_bytes.len())
        .map_err(|_| HostdError::Protocol("LogPushResponse exceeds u32 length".to_owned()))?;
    tokio::time::timeout(read_timeout, async {
        stream.write_all(&resp_len.to_be_bytes()).await?;
        stream.write_all(&resp_bytes).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| HostdError::Protocol("direct log push response write timed out".to_owned()))??;
    Ok(())
}

/// Client helper for sending a direct Owner->`hostd` signed log push over any stream
/// and verifying the returned signed [`RevocationAck`].
pub async fn send_direct_log_push<S>(
    mut stream: S,
    items: Vec<LogPushItem>,
) -> Result<(LogPushResponse, Option<RevocationAck>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = LogPushRequest { entries: items };
    let req_bytes = serde_json::to_vec(&req)
        .map_err(|err| HostdError::Protocol(format!("failed to encode LogPushRequest: {err}")))?;
    let req_len = u32::try_from(req_bytes.len())
        .map_err(|_| HostdError::Protocol("LogPushRequest exceeds u32 length".to_owned()))?;
    stream.write_all(&req_len.to_be_bytes()).await?;
    stream.write_all(&req_bytes).await?;
    stream.flush().await?;

    let mut resp_buf = Vec::new();
    read_bounded_frame_into(
        &mut stream,
        &mut resp_buf,
        MAX_LOG_PUSH_FRAME_BYTES,
        DEFAULT_LOG_PUSH_READ_TIMEOUT,
    )
    .await?;
    let resp: LogPushResponse = serde_json::from_slice(&resp_buf)
        .map_err(|err| HostdError::Protocol(format!("invalid LogPushResponse JSON: {err}")))?;

    let ack = match &resp.revocation_ack_cbor_hex {
        Some(h) => {
            let raw = hex::decode(h).map_err(|err| {
                HostdError::Protocol(format!("invalid revocation_ack_cbor_hex: {err}"))
            })?;
            let parsed = RevocationAck::from_canonical_cbor(&raw)?;
            parsed.verify()?;
            Some(parsed)
        }
        None => None,
    };

    Ok((resp, ack))
}

/// Domain prefix for `hogman-registry` Ed25519 HTTP request proofs.
pub const REGISTRY_REQUEST_AUTH_DOMAIN: &str = "hogman-registry-auth-v2";

/// Maximum response body size accepted from `GET /v2/pens/{group_id}/entries` (8 MiB,
/// matching `hogman-registry` `MAX_ENTRY_BODY_BYTES`). Oversized responses fail closed.
const MAX_REGISTRY_ENTRIES_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Normalizes a target `url::Url` into its canonical lowercase ASCII `host[:port]` authority
/// (omitting default `:443` for `https` and `:80` for `http`).
pub fn normalized_url_authority(url: &url::Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| HostdError::Config("registry URL missing host".to_owned()))?
        .to_ascii_lowercase();
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host),
    }
}

/// Builds the canonical 7-line `\n`-terminated `hogman-registry` HTTP request-proof
/// signing message (Wave-2 contract):
///
/// ```text
/// hogman-registry-auth-v2\n
/// {authority}\n
/// {method}\n
/// {path_and_query}\n
/// {timestamp_unix}\n
/// {nonce_hex}\n
/// {body_hash_hex}\n
/// ```
pub fn canonical_request_auth_message(
    authority: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    nonce_hex: &str,
    body: &[u8],
) -> String {
    let body_hash_hex = hex::encode(blake3::hash(body).as_bytes());
    format!(
        "{REGISTRY_REQUEST_AUTH_DOMAIN}\n{authority}\n{method}\n{path_and_query}\n{timestamp_unix}\n{nonce_hex}\n{body_hash_hex}\n"
    )
}

fn attach_registry_auth_headers(
    req: reqwest::RequestBuilder,
    host_sk: Option<&Ed25519SecretKey>,
    authority: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> reqwest::RequestBuilder {
    let req = req.header(http::header::HOST, authority);
    let Some(sk) = host_sk else {
        return req;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut nonce_bytes = [0u8; 16];
    let _ = rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut nonce_bytes);
    let nonce_hex = hex::encode(nonce_bytes);
    let msg = canonical_request_auth_message(authority, method, path_and_query, ts, &nonce_hex, body);
    let sig = sk.sign(msg.as_bytes());
    req.header("x-hogman-pubkey", sk.public_key().to_hex())
        .header("x-hogman-timestamp", ts.to_string())
        .header("x-hogman-nonce", nonce_hex)
        .header("x-hogman-signature", hex::encode(sig.as_bytes()))
}

/// One parsed Server-Sent Events (SSE) message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseMessage {
    pub event: Option<String>,
    pub data: String,
}

/// Bounded streaming SSE parser enforcing a hard `max_frame_bytes` ceiling (default 4 MiB).
///
/// Never silently truncates or drops bytes past the limit (`#4322` Low): any line or event
/// payload exceeding `max_frame_bytes` immediately fails closed with [`HostdError::Protocol`].
#[derive(Debug, Clone)]
pub struct SseStreamParser {
    line_buf: Vec<u8>,
    event_type: Option<String>,
    data_buf: String,
    max_frame_bytes: usize,
}

impl Default for SseStreamParser {
    fn default() -> Self {
        Self::new(MAX_LOG_PUSH_FRAME_BYTES)
    }
}

impl SseStreamParser {
    /// Creates a new bounded SSE parser with `max_frame_bytes` limit.
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event_type: None,
            data_buf: String::new(),
            max_frame_bytes,
        }
    }

    /// Feeds raw bytes from the SSE response stream, returning all complete [`SseMessage`]s
    /// dispatched by blank-line event boundaries or failing closed if any line/event exceeds
    /// `max_frame_bytes` or contains invalid UTF-8.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseMessage>> {
        let mut messages = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if let Some(msg) = self.process_line_buf()? {
                    messages.push(msg);
                }
            } else {
                if self.line_buf.len() >= self.max_frame_bytes {
                    return Err(HostdError::Protocol(format!(
                        "SSE watch line exceeded maximum {} byte frame limit",
                        self.max_frame_bytes
                    )));
                }
                self.line_buf.push(b);
            }
        }
        Ok(messages)
    }

    /// Flushes any trailing partial line and buffered event upon clean stream EOF.
    pub fn finish(&mut self) -> Result<Vec<SseMessage>> {
        let mut messages = Vec::new();
        if !self.line_buf.is_empty()
            && let Some(msg) = self.process_line_buf()?
        {
            messages.push(msg);
        }
        if let Some(msg) = self.flush_event() {
            messages.push(msg);
        }
        Ok(messages)
    }

    fn process_line_buf(&mut self) -> Result<Option<SseMessage>> {
        if self.line_buf.last() == Some(&b'\r') {
            self.line_buf.pop();
        }
        let line = match std::str::from_utf8(&self.line_buf) {
            Ok(s) => s,
            Err(err) => {
                self.line_buf.clear();
                return Err(HostdError::Protocol(format!(
                    "invalid UTF-8 in SSE watch line: {err}"
                )));
            }
        };

        let dispatched = if line.is_empty() {
            self.flush_event()
        } else if line.starts_with(':') {
            // SSE comment / keepalive.
            None
        } else if let Some(ev) = line.strip_prefix("event:") {
            self.event_type = Some(ev.trim().to_owned());
            None
        } else if let Some(raw_data) = line.strip_prefix("data:") {
            let piece = raw_data.strip_prefix(' ').unwrap_or(raw_data);
            let extra = if self.data_buf.is_empty() {
                piece.len()
            } else {
                piece.len().saturating_add(1)
            };
            if self.data_buf.len().saturating_add(extra) > self.max_frame_bytes {
                self.line_buf.clear();
                return Err(HostdError::Protocol(format!(
                    "SSE event data exceeded maximum {} byte frame limit",
                    self.max_frame_bytes
                )));
            }
            if !self.data_buf.is_empty() {
                self.data_buf.push('\n');
            }
            self.data_buf.push_str(piece);
            None
        } else {
            // Ignore `id:` / `retry:` / unrecognized SSE fields per WHATWG SSE spec.
            None
        };

        self.line_buf.clear();
        Ok(dispatched)
    }

    fn flush_event(&mut self) -> Option<SseMessage> {
        if self.event_type.is_none() && self.data_buf.is_empty() {
            return None;
        }
        let event = self.event_type.take();
        let data = std::mem::take(&mut self.data_buf);
        Some(SseMessage { event, data })
    }
}

/// Default page size requested from `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=<n>`.
pub const DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT: usize = 200;

/// Maximum number of paginated `/entries` pages fetched in a single catch-up sync (infinite-loop guard).
const MAX_REGISTRY_ENTRIES_PAGES: usize = 10_000;

#[derive(Debug, Deserialize)]
struct RegistryEntriesResponse {
    entries: Vec<RegistryFetchedEntry>,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    next_since_seq: u64,
}

#[derive(Debug, Deserialize)]
struct RegistryFetchedEntry {
    seq: u64,
    entry_cbor_hex: String,
    #[serde(default)]
    checkpoint_blob_cbor_hex: Option<String>,
}

async fn read_bounded_http_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        HostdError::Upstream(format!("failed reading registry response chunk: {err}"))
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(HostdError::Protocol(format!(
                "registry HTTP response exceeded maximum {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn send_revocation_ack_to_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    ack: &RevocationAck,
) {
    let Ok(ack_cbor) = ack.to_canonical_cbor() else {
        return;
    };
    let ack_path = format!("/v2/pens/{group_hex}/revocation-ack");
    let ack_url = format!(
        "{}{ack_path}",
        config.registry_url.as_str().trim_end_matches('/')
    );
    let req = attach_registry_auth_headers(
        http_client
            .put(&ack_url)
            .header(http::header::CONTENT_TYPE, "application/cbor"),
        acl.host_sk.as_ref(),
        authority,
        "PUT",
        &ack_path,
        &ack_cbor,
    );
    let _ = req.body(ack_cbor).send().await;
}

async fn fetch_checkpoint_blob_from_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    blob_hash: &EntryHash,
) -> Result<CheckpointBlob> {
    let path_and_query = format!("/v2/pens/{group_hex}/checkpoints/{}", blob_hash.to_hex());
    let url = format!(
        "{}{path_and_query}",
        config.registry_url.as_str().trim_end_matches('/')
    );
    let req = attach_registry_auth_headers(
        http_client.get(&url),
        acl.host_sk.as_ref(),
        authority,
        "GET",
        &path_and_query,
        &[],
    );
    let resp = req.send().await.map_err(|err| {
        HostdError::Upstream(format!("failed fetching checkpoint blob from registry: {err}"))
    })?;
    if !resp.status().is_success() {
        return Err(HostdError::Upstream(format!(
            "registry checkpoint fetch returned HTTP {}",
            resp.status()
        )));
    }
    let bytes = read_bounded_http_body(resp, MAX_LOG_PUSH_FRAME_BYTES).await?;
    Ok(CheckpointBlob::from_canonical_cbor(&bytes)?)
}

/// Performs a paginated catch-up refetch via
/// `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=200` and applies every
/// fetched page in strict sequence order (`#4322 #4`, `#4324`).
///
/// Signs each page's exact `authority` + `path_and_query`, verifies Genesis pin and
/// monotonic `min_owner_epoch` fail-closed, guards against pagination stalls/infinite
/// loops, fetches out-of-line checkpoint blobs when needed, and posts the resulting
/// signed [`RevocationAck`].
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
    let limit = page_limit.clamp(1, 500);
    let mut cursor = since_seq;
    let mut total_applied = 0usize;
    let mut last_ack: Option<RevocationAck> = None;
    let mut saw_any_entry = false;
    let mut max_fetched_owner_epoch = 0u64;

    for page_idx in 0..MAX_REGISTRY_ENTRIES_PAGES {
        let path_and_query =
            format!("/v2/pens/{group_hex}/entries?since_seq={cursor}&limit={limit}");
        let url = format!(
            "{}{path_and_query}",
            config.registry_url.as_str().trim_end_matches('/')
        );
        let req = attach_registry_auth_headers(
            http_client.get(&url),
            acl.host_sk.as_ref(),
            authority,
            "GET",
            &path_and_query,
            &[],
        );
        let resp = req.send().await.map_err(|err| {
            HostdError::Upstream(format!("registry resync /entries fetch failed: {err}"))
        })?;
        if !resp.status().is_success() {
            return Err(HostdError::Upstream(format!(
                "registry resync /entries returned HTTP {}",
                resp.status()
            )));
        }
        let body = read_bounded_http_body(resp, MAX_REGISTRY_ENTRIES_RESPONSE_BYTES).await?;
        let mut parsed: RegistryEntriesResponse = serde_json::from_slice(&body).map_err(|err| {
            HostdError::Protocol(format!("invalid registry /entries JSON response: {err}"))
        })?;
        parsed.entries.sort_by_key(|e| e.seq);

        let max_page_seq = parsed.entries.last().map(|e| e.seq);
        let mut batch: Vec<(SignedLogEntry, Option<CheckpointBlob>)> =
            Vec::with_capacity(parsed.entries.len());
        for item in parsed.entries {
            let raw_entry = hex::decode(&item.entry_cbor_hex).map_err(|err| {
                HostdError::Protocol(format!("invalid entry_cbor_hex at seq {}: {err}", item.seq))
            })?;
            let entry = SignedLogEntry::from_canonical_cbor(&raw_entry)?;
            if entry.body.seq == 1 {
                acl.verify_genesis_entry_matches_pin(&entry)?;
            }
            saw_any_entry = true;
            max_fetched_owner_epoch = max_fetched_owner_epoch.max(entry.body.owner_epoch);
            let blob = if let Some(ref bhex) = item.checkpoint_blob_cbor_hex {
                let raw_blob = hex::decode(bhex).map_err(|err| {
                    HostdError::Protocol(format!(
                        "invalid checkpoint_blob_cbor_hex at seq {}: {err}",
                        item.seq
                    ))
                })?;
                Some(CheckpointBlob::from_canonical_cbor(&raw_blob)?)
            } else if let LogOp::EmitCheckpoint(ref cp_op) = entry.body.op {
                Some(
                    fetch_checkpoint_blob_from_registry(
                        acl,
                        config,
                        http_client,
                        group_hex,
                        authority,
                        &cp_op.checkpoint_blob_hash,
                    )
                    .await?,
                )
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

        // Guard against stalled or infinite pagination loops: require a non-empty page
        // and a strictly advancing cursor on every continuation page.
        let Some(page_max) = max_page_seq else {
            return Err(HostdError::Protocol(format!(
                "registry /entries returned empty page with has_more=true at cursor {cursor}"
            )));
        };
        let next_cursor = if parsed.next_since_seq > cursor {
            parsed.next_since_seq
        } else if page_max > cursor {
            page_max
        } else {
            return Err(HostdError::Protocol(format!(
                "registry /entries pagination cursor stalled at {cursor} with has_more=true"
            )));
        };
        if page_idx + 1 >= MAX_REGISTRY_ENTRIES_PAGES {
            return Err(HostdError::Protocol(format!(
                "registry /entries pagination exceeded maximum {MAX_REGISTRY_ENTRIES_PAGES} pages"
            )));
        }
        cursor = next_cursor;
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
) {
    let head_seq = acl.head_seq().await;
    warn!(
        head_seq,
        reason,
        "triggering catch-up refetch via GET /v2/pens/.../entries?since_seq"
    );
    match refetch_entries_from_registry(acl, config, http_client, group_hex, authority, head_seq)
        .await
    {
        Ok(applied) if applied > 0 => {
            debug!(applied, "registry resync catch-up applied missed entries");
        }
        Ok(_) if head_seq > 0 => {
            // Possible RotateOwner rollback to seq <= old head_seq; retry full since_seq=0 fetch.
            if let Err(err) =
                refetch_entries_from_registry(acl, config, http_client, group_hex, authority, 0)
                    .await
            {
                warn!(%err, "full since_seq=0 resync fallback failed");
            }
        }
        Ok(_) => {}
        Err(err) => {
            warn!(%err, head_seq, "catch-up resync failed; attempting since_seq=0 fallback");
            if head_seq > 0
                && let Err(fallback_err) = refetch_entries_from_registry(
                    acl,
                    config,
                    http_client,
                    group_hex,
                    authority,
                    0,
                )
                .await
            {
                warn!(%fallback_err, "full since_seq=0 resync fallback failed");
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
/// If the registry is unreachable, logs a warning and retries with bounded exponential
/// backoff while `hostd` continues serving local peers uninterrupted.
pub fn spawn_registry_watch_loop(
    acl: Arc<AclController>,
    config: RegistryWatchConfig,
    http_client: reqwest::Client,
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

        loop {
            if cancel.is_cancelled() || acl.is_self_revoked() {
                break;
            }

            let since_seq = acl.head_seq().await;
            let watch_path_and_query = format!("/v2/pens/{group_hex}/watch?since_seq={since_seq}");
            let watch_url = format!(
                "{}{watch_path_and_query}",
                config.registry_url.as_str().trim_end_matches('/')
            );

            debug!(url = %watch_url, since_seq, "connecting to hogman-registry SSE watch stream");

            let req = attach_registry_auth_headers(
                http_client
                    .get(&watch_url)
                    .header(http::header::ACCEPT, "text/event-stream"),
                acl.host_sk.as_ref(),
                &authority,
                "GET",
                &watch_path_and_query,
                &[],
            );
            let resp_fut = req.send();
            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = resp_fut => r,
            };

            match resp {
                Ok(mut r) if r.status().is_success() => {
                    backoff = min_backoff;
                    let mut parser = SseStreamParser::new(MAX_LOG_PUSH_FRAME_BYTES);

                    loop {
                        let next_chunk = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            c = r.chunk() => c,
                        };
                        match next_chunk {
                            Ok(Some(bytes)) => match parser.push_bytes(&bytes) {
                                Ok(messages) => {
                                    for msg in messages {
                                        handle_sse_message(
                                            &acl,
                                            &config,
                                            &http_client,
                                            &group_hex,
                                            &authority,
                                            msg,
                                        )
                                        .await;
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        %err,
                                        "registry watch SSE frame failed validation (e.g. > 4 MiB); closing stream fail-closed and reconnecting"
                                    );
                                    break;
                                }
                            },
                            Ok(None) => {
                                match parser.finish() {
                                    Ok(messages) => {
                                        for msg in messages {
                                            handle_sse_message(
                                                &acl,
                                                &config,
                                                &http_client,
                                                &group_hex,
                                                &authority,
                                                msg,
                                            )
                                            .await;
                                        }
                                    }
                                    Err(err) => {
                                        warn!(%err, "registry watch trailing SSE frame failed validation");
                                    }
                                }
                                break;
                            }
                            Err(err) => {
                                warn!(%err, "registry watch stream read error; will reconnect");
                                break;
                            }
                        }
                    }
                }
                Ok(r) => {
                    warn!(
                        status = %r.status(),
                        "registry watch stream returned non-2xx; continuing local-first service"
                    );
                }
                Err(err) => {
                    warn!(
                        %err,
                        "registry watch stream unreachable; continuing local-first service (zero cloud kill-switch)"
                    );
                }
            }

            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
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
) {
    if msg.event.as_deref() == Some("resync") {
        trigger_catchup_resync(
            acl,
            config,
            http_client,
            group_hex,
            authority,
            "SSE event: resync",
        )
        .await;
        return;
    }

    let json_payload = msg.data.trim();
    if json_payload.is_empty() {
        return;
    }
    let item: LogPushItem = match serde_json::from_str(json_payload) {
        Ok(i) => i,
        Err(err) => {
            warn!(%err, "ignoring malformed registry watch frame");
            return;
        }
    };
    let (entry, blob) = match item.decode() {
        Ok(pair) => pair,
        Err(err) => {
            warn!(%err, "ignoring invalid CBOR entry from registry watch");
            return;
        }
    };

    if entry.body.seq == 1
        && let Err(err) = acl.verify_genesis_entry_matches_pin(&entry)
    {
        warn!(%err, "rejecting forged Genesis entry from registry watch");
        return;
    }

    let (head_seq, head_hash) = acl.head_seq_and_hash().await;
    let expected_next_seq = head_seq.saturating_add(1);
    let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));

    let has_seq_gap = entry.body.seq > expected_next_seq;
    let has_prev_hash_mismatch =
        entry.body.seq > head_seq && !is_rotate_owner && entry.body.prev_hash != head_hash;

    if has_seq_gap || has_prev_hash_mismatch {
        let reason = if has_seq_gap {
            "SSE entry seq gap detected"
        } else {
            "SSE entry prev_hash mismatch detected"
        };
        trigger_catchup_resync(acl, config, http_client, group_hex, authority, reason).await;

        // If the refetch did not already advance past this entry, apply it now if contiguous.
        let post_head = acl.head_seq().await;
        if entry.body.seq > post_head || is_rotate_owner {
            match acl.ingest_log_batch(vec![(entry, blob)]).await {
                Ok((outcomes, Some(ack))) if !outcomes.is_empty() => {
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
                Ok(_) => {}
                Err(err) => {
                    warn!(%err, "failed applying SSE entry after catch-up resync");
                }
            }
        }
        return;
    }

    match acl.ingest_log_batch(vec![(entry, blob)]).await {
        Ok((outcomes, Some(ack))) if !outcomes.is_empty() => {
            send_revocation_ack_to_registry(acl, config, http_client, group_hex, authority, &ack)
                .await;
        }
        Ok(_) => {}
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
            .await;
        }
        Err(err) => {
            warn!(%err, "failed to apply Layer-0 entry from registry watch");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_rejects_oversized_frame_fail_closed_without_dropping_bytes() {
        let mut parser = SseStreamParser::new(64);
        let oversized = format!("data: {}\n\n", "a".repeat(80));
        let err = parser
            .push_bytes(oversized.as_bytes())
            .expect_err("line exceeding max_frame_bytes MUST fail closed");
        assert!(
            err.to_string().contains("exceeded maximum"),
            "unexpected error: {err}"
        );

        // Also test multi-line event whose combined data exceeds max_frame_bytes.
        let mut multi_parser = SseStreamParser::new(32);
        let part1 = format!("data: {}\n", "b".repeat(20));
        let part2 = format!("data: {}\n\n", "c".repeat(20));
        assert!(multi_parser.push_bytes(part1.as_bytes()).unwrap().is_empty());
        assert!(
            multi_parser.push_bytes(part2.as_bytes()).is_err(),
            "multi-line event exceeding max_frame_bytes MUST fail closed"
        );
    }

    #[test]
    fn sse_parser_parses_event_resync_and_log_entry_frames() {
        let mut parser = SseStreamParser::default();
        let raw = b"event: resync\ndata: {\"reason\":\"lagged\"}\n\nevent: log_entry\ndata: {\"entry_cbor_hex\":\"aa\"}\n\n";
        let msgs = parser.push_bytes(raw).expect("valid SSE frames");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].event.as_deref(), Some("resync"));
        assert_eq!(msgs[0].data, "{\"reason\":\"lagged\"}");
        assert_eq!(msgs[1].event.as_deref(), Some("log_entry"));
        assert_eq!(msgs[1].data, "{\"entry_cbor_hex\":\"aa\"}");

        // Also test event: resync with empty data line.
        let msgs2 = parser.push_bytes(b"event: resync\n\n").expect("resync without data");
        assert_eq!(msgs2.len(), 1);
        assert_eq!(msgs2[0].event.as_deref(), Some("resync"));
        assert!(msgs2[0].data.is_empty());
    }

    #[test]
    fn canonical_auth_message_matches_exact_7_line_contract() {
        let authority =
            normalized_url_authority(&url::Url::parse("https://Registry.Example:443/v2").unwrap())
                .unwrap();
        assert_eq!(authority, "registry.example");

        let authority_port =
            normalized_url_authority(&url::Url::parse("http://127.0.0.1:8080/v2").unwrap())
                .unwrap();
        assert_eq!(authority_port, "127.0.0.1:8080");

        let msg = canonical_request_auth_message(
            "127.0.0.1:8080",
            "GET",
            "/v2/pens/abcd/entries?since_seq=5",
            1_750_000_000,
            "00112233",
            b"",
        );
        let body_hash = hex::encode(blake3::hash(b"").as_bytes());
        assert_eq!(
            msg,
            format!(
                "hogman-registry-auth-v2\n127.0.0.1:8080\nGET\n/v2/pens/abcd/entries?since_seq=5\n1750000000\n00112233\n{body_hash}\n"
            )
        );
    }

    fn make_unit_test_genesis(
        owner_sk: &Ed25519SecretKey,
        host_sk: &Ed25519SecretKey,
    ) -> (
        GroupId,
        hogman_dag::GeneratedRecoveryBundle,
        hogman_dag::Gmk,
        SignedLogEntry,
    ) {
        use hogman_dag::{
            DirectorySnapshot, GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair,
            PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_device_pop, wrap_gmk,
        };
        let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_pk = host_sk.public_key();
        let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(host_sk, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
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
                pk_recovery: rec.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec.ek_recovery.clone(),
                enc_dk_recovery: rec.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(owner_sk)
        .unwrap();
        (group_id, rec, gmk, genesis)
    }

    fn make_unit_test_add_device(
        state: &AuthorityState,
        owner_sk: &Ed25519SecretKey,
        gmk: &hogman_dag::Gmk,
        dev_sk: &Ed25519SecretKey,
    ) -> SignedLogEntry {
        use hogman_dag::{
            AddDeviceOp, HybridKemKeyPair, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
            sign_device_pop, wrap_gmk,
        };
        let group_id = state.group_id();
        let kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let ek = kem.public_key().unwrap();
        let pop = sign_device_pop(dev_sk, &group_id, &ek).unwrap();
        let wrap = wrap_gmk(
            gmk,
            &ek,
            &group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            &dev_sk.public_key(),
        )
        .unwrap();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: wrap,
            })),
        }
        .sign(owner_sk)
        .unwrap()
    }

    #[tokio::test]
    async fn paginated_entries_catchup_fetches_all_pages_and_guards_stalled_cursor() {
        use bytes::Bytes;
        use hogman_dag::Ed25519Signature;
        use http::{Method, Request, Response, StatusCode, header};
        use http_body_util::Full;
        use hyper::body::Incoming;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

        let initial_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        let mut full_state = initial_state.clone();
        let mut extra_entries = Vec::new();
        for _ in 0..5 {
            let dev_sk = Ed25519SecretKey::generate().unwrap();
            let entry = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &dev_sk);
            full_state.apply_entry(entry.clone(), None).unwrap();
            extra_entries.push(entry);
        }
        assert_eq!(full_state.head_seq(), 6);

        let acl = AclController::new(initial_state, host_pk, Some(host_sk.clone())).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_host = addr.to_string();
        let pages_served = Arc::new(AtomicUsize::new(0));
        let pages_served_srv = Arc::clone(&pages_served);
        let extra_arc = Arc::new(extra_entries);
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();

        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = cancel_srv.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, _)) = acc else { break };
                let extra = Arc::clone(&extra_arc);
                let expected_host = expected_host.clone();
                let pages = Arc::clone(&pages_served_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let extra = Arc::clone(&extra);
                        let expected_host = expected_host.clone();
                        let pages = Arc::clone(&pages);
                        async move {
                            if req.method() == Method::GET && req.uri().path().ends_with("/entries")
                            {
                                // Verify exact 7-line request-proof signature over authority + path_and_query!
                                let host_hdr = req
                                    .headers()
                                    .get(header::HOST)
                                    .unwrap()
                                    .to_str()
                                    .unwrap();
                                assert_eq!(host_hdr, expected_host);
                                let ts: i64 = req
                                    .headers()
                                    .get("x-hogman-timestamp")
                                    .unwrap()
                                    .to_str()
                                    .unwrap()
                                    .parse()
                                    .unwrap();
                                let nonce = req
                                    .headers()
                                    .get("x-hogman-nonce")
                                    .unwrap()
                                    .to_str()
                                    .unwrap();
                                let sig_hex = req
                                    .headers()
                                    .get("x-hogman-signature")
                                    .unwrap()
                                    .to_str()
                                    .unwrap();
                                let sig_bytes: [u8; 64] =
                                    hex::decode(sig_hex).unwrap().try_into().unwrap();
                                let pq = req.uri().path_and_query().unwrap().as_str();
                                let msg = canonical_request_auth_message(
                                    host_hdr, "GET", pq, ts, nonce, &[],
                                );
                                host_pk
                                    .verify_strict(msg.as_bytes(), &Ed25519Signature(sig_bytes))
                                    .expect("every paginated /entries page must carry valid 7-line sig");

                                let query = req.uri().query().unwrap_or("");
                                let mut since_seq = 0u64;
                                let mut limit = 2usize;
                                for kv in query.split('&') {
                                    if let Some(v) = kv.strip_prefix("since_seq=") {
                                        since_seq = v.parse().unwrap();
                                    } else if let Some(v) = kv.strip_prefix("limit=") {
                                        limit = v.parse().unwrap();
                                    }
                                }

                                let remaining: Vec<&SignedLogEntry> = extra
                                    .iter()
                                    .filter(|e| e.body.seq > since_seq)
                                    .collect();
                                let take_n = remaining.len().min(limit);
                                let has_more = remaining.len() > take_n;
                                let slice = &remaining[..take_n];
                                let next_since_seq =
                                    slice.last().map(|e| e.body.seq).unwrap_or(since_seq);
                                let json_entries: Vec<_> = slice
                                    .iter()
                                    .map(|e| {
                                        serde_json::json!({
                                            "seq": e.body.seq,
                                            "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                                        })
                                    })
                                    .collect();
                                pages.fetch_add(1, Ordering::SeqCst);
                                let body = serde_json::json!({
                                    "entries": json_entries,
                                    "has_more": has_more,
                                    "next_since_seq": next_since_seq,
                                })
                                .to_string();
                                return Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                );
                            }
                            Ok(Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let watch_cfg = RegistryWatchConfig {
            registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        };
        let group_hex = group_id.to_hex();
        let authority = normalized_url_authority(&watch_cfg.registry_url).unwrap();
        let applied = refetch_entries_from_registry_with_limit(
            &acl,
            &watch_cfg,
            &reqwest::Client::new(),
            &group_hex,
            &authority,
            1,
            2,
        )
        .await
        .expect("paginated catch-up must fetch all 3 pages cleanly");

        assert_eq!(applied, 5, "all 5 entries across 3 pages must be applied");
        assert_eq!(acl.head_seq().await, 6);
        assert_eq!(pages_served.load(Ordering::SeqCst), 3);

        cancel.cancel();

        // Also test infinite-loop guard when server returns has_more=true with empty page!
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let stall_cancel = CancellationToken::new();
        let stall_c = stall_cancel.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = stall_c.cancelled() => break,
                    r = stall_listener.accept() => r,
                };
                let Ok((tcp, _)) = acc else { break };
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<Incoming>| async move {
                        let body = serde_json::json!({
                            "entries": [],
                            "has_more": true,
                            "next_since_seq": 6,
                        })
                        .to_string();
                        Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        let stall_cfg = RegistryWatchConfig {
            registry_url: url::Url::parse(&format!("http://{stall_addr}")).unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        };
        let stall_auth = normalized_url_authority(&stall_cfg.registry_url).unwrap();
        assert!(
            refetch_entries_from_registry_with_limit(
                &acl,
                &stall_cfg,
                &reqwest::Client::new(),
                &group_hex,
                &stall_auth,
                6,
                2,
            )
            .await
            .is_err(),
            "empty page with has_more=true MUST fail closed instead of looping"
        );
        stall_cancel.cancel();
    }

    #[tokio::test]
    async fn monotonic_min_owner_epoch_persists_and_rejects_downgrade() {
        use hogman_dag::{
            DirectorySnapshot, Gmk, PROTOCOL_VERSION, RotateOwnerOp, SigAlg, UnsignedLogEntry,
            WrapAlg, compute_key_commit, encrypt_directory, sign_acme_owner_rotate, wrap_gmk,
        };

        let owner1_sk = Ed25519SecretKey::generate().unwrap();
        let owner2_sk = Ed25519SecretKey::generate().unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let (group_id, rec, _gmk1, genesis) = make_unit_test_genesis(&owner1_sk, &host_sk);
        let state_epoch1 = AuthorityState::from_genesis(genesis).unwrap();
        let genesis_hash = state_epoch1.genesis_hash();
        let genesis_pk_owner = state_epoch1.genesis_pk_owner();

        let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let log_path = std::env::temp_dir().join(format!(
            "hogman-hostd-epoch-pin-{}-{nonce}.json",
            std::process::id()
        ));

        // Start controller at epoch 1 with durable persistence.
        let acl = AclController::with_pin_and_persistence(
            state_epoch1.clone(),
            host_pk,
            Some(host_sk.clone()),
            genesis_hash,
            genesis_pk_owner,
            1,
            Some(log_path.clone()),
        )
        .unwrap();
        assert_eq!(acl.min_owner_epoch(), 1);

        // Apply RotateOwner advancing owner_epoch 1 -> 2.
        let rec_secrets = rec.phrase.derive_secrets();
        let rec_sk = rec_secrets.sk_recovery();
        let gmk2 = Gmk::generate().unwrap();
        let ns1_rotate_sig =
            sign_acme_owner_rotate(rec_sk, &group_id, 2, &owner2_sk.public_key());
        let rotate_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state_epoch1.head_hash(),
            owner_epoch: 2,
            recovery_epoch: 1,
            author: rec.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: owner2_sk.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: 1,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
                recovery_wrap: wrap_gmk(&gmk2, &rec.ek_recovery, &group_id, 2, 2, &rec.pk_recovery)
                    .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    2,
                    2,
                    2,
                    &owner2_sk.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                ns1_rotate_sig,
            })),
        }
        .sign(rec_sk)
        .unwrap();

        acl.apply_log_entry(rotate_entry, None).await.unwrap();
        assert_eq!(
            acl.min_owner_epoch(),
            2,
            "min_owner_epoch must advance monotonically to 2"
        );

        // Reloading persisted log returns observed min_owner_epoch = 2.
        let (reloaded, _, observed_min) = load_authority_log_from_file_with_pin(
            &log_path,
            &genesis_hash,
            &genesis_pk_owner,
            1,
        )
        .unwrap();
        assert_eq!(reloaded.owner_epoch(), 2);
        assert_eq!(observed_min, 2);

        // Attempting to initialize AclController with older epoch-1 state against persisted epoch-2 log MUST fail closed!
        assert!(
            AclController::with_pin_and_persistence(
                state_epoch1.clone(),
                host_pk,
                Some(host_sk.clone()),
                genesis_hash,
                genesis_pk_owner,
                1,
                Some(log_path.clone()),
            )
            .is_err(),
            "starting with older owner_epoch=1 against persisted min_owner_epoch=2 MUST fail closed"
        );

        // Explicitly requiring min_owner_epoch=2 against epoch-1 persisted file MUST fail closed!
        let old_log_path = std::env::temp_dir().join(format!(
            "hogman-hostd-epoch-old-{}-{nonce}.json",
            std::process::id()
        ));
        save_authority_state_to_file(&old_log_path, &state_epoch1).unwrap();
        assert!(
            load_authority_log_from_file_with_pin(
                &old_log_path,
                &genesis_hash,
                &genesis_pk_owner,
                2,
            )
            .is_err(),
            "reloading epoch-1 log with min_owner_epoch=2 MUST fail closed"
        );

        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_file(&old_log_path);
    }
}
