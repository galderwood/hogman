use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use hogman_dag::{
    AuthorityState, CertGrant, CheckpointBlob, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    GroupId, LogOp, PenSlugBinding, PenSlugBindingStatus, RevocationAck, SignedLogEntry,
};
use tokio::sync::{RwLock, broadcast, watch};
use tokio_util::sync::CancellationToken;

use super::identity::{PeerIdentityMap, PeerIdentityView, filter_peer_identities_for_state};
use super::persistence::{
    build_persisted_authority_log, load_authority_log_from_file_with_pin, save_authority_log_atomic,
};
use super::pin::{load_authority_pin_file, verify_pin_matches_genesis, verify_state_against_pin};
use super::registry_watch::RegistryWatchFreshness;
use super::session::{
    AclScope, ConnectionCloser, HOSTD_CLOSE_CODE_FROZEN, HOSTD_CLOSE_CODE_PENDING_DELETE,
    HOSTD_CLOSE_CODE_REVOKED, PeerConnectionGuard, RegisteredSession, SessionCancellationGuard,
};
use crate::config::ShareScope;
use crate::http_proxy::ShareCertResolver;
use crate::{HostdError, Result};

/// Callback invoked whenever [`AclController`] ingests newly verified external Layer-0
/// entries (via `ALPN_REVOCATION_PUSH` or `WebStreamPreamble` peer gossip) so an embedded
/// daemon's single writer can persist them cleanly.
pub type ExternalEntriesHook = Arc<dyn Fn(Vec<SignedLogEntry>) + Send + Sync>;

pub(super) struct AuthorityRuntimeState {
    pub(super) state: AuthorityState,
    pub(super) checkpoint_blobs: BTreeMap<u64, CheckpointBlob>,
}

/// Thread-safe Layer-0 authority & instant revocation controller for one pen.
pub struct AclController {
    pub(super) group_id: GroupId,
    pub(super) pinned_genesis_hash: EntryHash,
    pub(super) pinned_pk_owner: Ed25519PublicKey,
    pub(super) min_owner_epoch: AtomicU64,
    pub(super) max_attestation_owner_epoch: AtomicU64,
    pub(super) max_attestation_recovery_epoch: AtomicU64,
    pub(super) host_pubkey: Ed25519PublicKey,
    pub(super) host_sk: Option<Ed25519SecretKey>,
    pub(super) state: RwLock<AuthorityRuntimeState>,
    authority_log_path: Option<PathBuf>,
    persist_lock: tokio::sync::Mutex<()>,
    pub(super) sessions:
        DashMap<(Ed25519PublicKey, AclScope), DashMap<u64, Arc<RegisteredSession>>>,
    pub(super) connections: DashMap<Ed25519PublicKey, DashMap<u64, Arc<dyn ConnectionCloser>>>,
    next_id: AtomicU64,
    pub(super) self_revoked: AtomicBool,
    pub(super) unverified_fail_closed: AtomicBool,
    pub(super) stopped: AtomicBool,
    pub(super) frozen: AtomicBool,
    pub(super) pending_delete: AtomicBool,
    pub(super) self_revoked_cancel: CancellationToken,
    cert_resolver: std::sync::RwLock<Option<Arc<ShareCertResolver>>>,
    pub(super) on_external_entries: std::sync::RwLock<Option<ExternalEntriesHook>>,
    pub(super) latest_ack: std::sync::RwLock<Option<RevocationAck>>,
    pub(super) ack_tx: broadcast::Sender<RevocationAck>,
    pub(super) state_rev_tx: watch::Sender<u64>,
    registry_watch_freshness: Arc<RegistryWatchFreshness>,
    pub(super) peer_identities: Arc<ArcSwap<PeerIdentityMap>>,
}

impl fmt::Debug for AclController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclController")
            .field("group_id", &self.group_id)
            .field("min_owner_epoch", &self.min_owner_epoch())
            .field("host_pubkey", &hex::encode(self.host_pubkey.as_bytes()))
            .field("authority_log_path", &self.authority_log_path)
            .field("self_revoked", &self.is_self_revoked())
            .field("unverified_fail_closed", &self.is_unverified_fail_closed())
            .field("stopped", &self.is_stopped())
            .field("active_session_buckets", &self.sessions.len())
            .field("active_connection_peers", &self.connections.len())
            .finish()
    }
}

impl AclController {
    /// Test-only helper creating an [`AclController`] pinned to `state`'s own Genesis.
    /// Production callers MUST use [`Self::with_pin_and_persistence`] with an explicit
    /// out-of-band `(pinned_genesis_hash, pinned_pk_owner, min_owner_epoch)` pin (`#4330 L`).
    #[cfg(test)]
    pub(crate) fn new(
        state: AuthorityState,
        host_pubkey: Ed25519PublicKey,
        host_sk: Option<Ed25519SecretKey>,
    ) -> Result<Arc<Self>> {
        Self::with_persistence_path(state, host_pubkey, host_sk, None)
    }

    /// Test-only helper creating an [`AclController`] pinned to `state`'s own Genesis
    /// with an optional durable `authority_log_path` (`#4330 L`).
    #[cfg(test)]
    pub(crate) fn with_persistence_path(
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
        let mut effective_min_att_owner_epoch = min_owner_epoch;
        let mut effective_min_att_recovery_epoch = 1u64;
        let mut checkpoint_blobs = BTreeMap::new();
        if let Some(ref path) = authority_log_path {
            if let Some(pin) = load_authority_pin_file(path)? {
                verify_pin_matches_genesis(
                    &pin,
                    state.group_id(),
                    &pinned_genesis_hash,
                    &pinned_pk_owner,
                )?;
                effective_min_owner_epoch = effective_min_owner_epoch.max(pin.min_owner_epoch);
                effective_min_att_owner_epoch =
                    effective_min_att_owner_epoch.max(pin.max_attestation_owner_epoch);
                effective_min_att_recovery_epoch =
                    effective_min_att_recovery_epoch.max(pin.max_attestation_recovery_epoch);
                verify_state_against_pin(&state, &pin)?;
            }
            if path.exists() {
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
        }

        // Enforce mandatory Genesis pin, monotonic min_owner_epoch, AND embedded spine
        // FreshnessAttestation high-water mark fail-closed!
        state.verify_genesis_and_epoch_pin(
            &pinned_genesis_hash,
            &pinned_pk_owner,
            effective_min_owner_epoch,
        )?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        state.verify_latest_freshness_attestation_pinned(
            now_unix,
            effective_min_att_owner_epoch.max(effective_min_owner_epoch),
            effective_min_att_recovery_epoch,
        )?;

        if let Some(cp) = state.checkpoint() {
            checkpoint_blobs.insert(cp.blob.seq, cp.blob.clone());
        }

        let group_id = state.group_id();
        let initial_min_owner_epoch = effective_min_owner_epoch.max(state.owner_epoch());
        let initial_att_owner_epoch = effective_min_att_owner_epoch
            .max(state.latest_freshness_attestation().owner_epoch)
            .max(initial_min_owner_epoch);
        let initial_att_recovery_epoch = effective_min_att_recovery_epoch
            .max(state.latest_freshness_attestation().recovery_epoch)
            .max(state.recovery_epoch());
        let initial_self_revoked = !state.is_host_active(&host_pubkey);
        let initial_frozen = state.is_frozen();
        let initial_pending_delete = state.is_pending_delete();
        let self_revoked_cancel = CancellationToken::new();
        if initial_self_revoked {
            self_revoked_cancel.cancel();
        }
        let (ack_tx, _) = broadcast::channel(64);
        let (state_rev_tx, _) = watch::channel(0u64);

        Ok(Arc::new(Self {
            group_id,
            pinned_genesis_hash,
            pinned_pk_owner,
            min_owner_epoch: AtomicU64::new(initial_min_owner_epoch),
            max_attestation_owner_epoch: AtomicU64::new(initial_att_owner_epoch),
            max_attestation_recovery_epoch: AtomicU64::new(initial_att_recovery_epoch),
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
            unverified_fail_closed: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            frozen: AtomicBool::new(initial_frozen),
            pending_delete: AtomicBool::new(initial_pending_delete),
            self_revoked_cancel,
            cert_resolver: std::sync::RwLock::new(None),
            on_external_entries: std::sync::RwLock::new(None),
            latest_ack: std::sync::RwLock::new(None),
            ack_tx,
            state_rev_tx,
            registry_watch_freshness: Arc::new(RegistryWatchFreshness::new()),
            peer_identities: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }))
    }

    /// Attaches a [`ShareCertResolver`] so any live Layer-0 update that leaves this host
    /// inactive (`!is_host_active`), freezes the pen (equivocation), or puts the pen into
    /// pending deletion immediately clears all cached TLS certificates atomically.
    pub fn attach_cert_resolver(&self, resolver: Arc<ShareCertResolver>) {
        let mut slot = self.cert_resolver.write().expect("poisoned");
        if self.is_self_revoked()
            || self.is_unverified_fail_closed()
            || self.is_stopped()
            || self.frozen.load(Ordering::Acquire)
            || self.pending_delete.load(Ordering::Acquire)
        {
            resolver.clear();
        }
        *slot = Some(resolver);
    }

    pub(super) fn clear_attached_cert_resolver(&self) {
        if let Some(resolver) = self.cert_resolver.read().expect("poisoned").as_ref() {
            resolver.clear();
        }
    }

    /// Attaches an optional callback invoked with newly applied external Layer-0 entries
    /// ingested via `ALPN_REVOCATION_PUSH` or `WebStreamPreamble` peer gossip.
    pub fn set_on_external_entries_hook(&self, hook: Option<ExternalEntriesHook>) {
        *self.on_external_entries.write().expect("poisoned") = hook;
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

    /// Returns this controller's monotonic `max_attestation_owner_epoch` high-water floor (`>= 1`).
    pub fn max_attestation_owner_epoch(&self) -> u64 {
        self.max_attestation_owner_epoch.load(Ordering::Acquire)
    }

    /// Returns this controller's monotonic `max_attestation_recovery_epoch` high-water floor (`>= 1`).
    pub fn max_attestation_recovery_epoch(&self) -> u64 {
        self.max_attestation_recovery_epoch.load(Ordering::Acquire)
    }

    /// Verifies that the current `AuthorityState` matches the pinned
    /// `(pinned_genesis_hash, pinned_pk_owner)`, monotonic `min_owner_epoch`, and
    /// monotonic freshness attestation high-water marks (`M1`).
    pub async fn verify_pinned_state(&self) -> Result<()> {
        let runtime = self.state.read().await;
        let min_owner_epoch = self.min_owner_epoch();
        runtime.state.verify_genesis_and_epoch_pin(
            &self.pinned_genesis_hash,
            &self.pinned_pk_owner,
            min_owner_epoch,
        )?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        runtime.state.verify_latest_freshness_attestation_pinned(
            now_unix,
            self.max_attestation_owner_epoch().max(min_owner_epoch),
            self.max_attestation_recovery_epoch().max(1),
        )?;
        Ok(())
    }

    /// Verifies a [`PenSlugBinding`] against the current live Layer-0 [`AuthorityState`],
    /// returning `Active` for the current `owner_epoch`, `Stale` for a legitimately signed
    /// prior epoch, or `Err` on forgery / wrong `group_id` / invalid slug / future epoch (`C5`).
    pub async fn verify_pen_slug_binding_status(
        &self,
        binding: &PenSlugBinding,
    ) -> Result<PenSlugBindingStatus> {
        let runtime = self.state.read().await;
        Ok(runtime.state.verify_pen_slug_binding_status(binding)?)
    }

    /// Wakes watchers (e.g. background ACME worker) after a live configuration reload such as
    /// updating `pen_slug_binding` on `SIGHUP`.
    pub fn notify_state_changed(&self) {
        self.state_rev_tx
            .send_modify(|rev| *rev = rev.saturating_add(1));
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

    /// Returns `true` if this controller failed closed due to an unverified authority state.
    pub fn is_unverified_fail_closed(&self) -> bool {
        self.unverified_fail_closed.load(Ordering::Acquire)
    }

    /// Marks this controller permanently stopped (e.g. graceful embedded stop) so no
    /// racing connection or self-dial stream can authorize after shutdown begins,
    /// without marking the host `self_revoked` (preserving cached ACME disk certs).
    pub fn mark_stopped(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.clear_peer_identities();
    }

    /// Returns the verified [`PeerIdentityView`] for `peer`, or `None` fail-closed when
    /// stopped, quarantined, frozen, pending delete, pre-Phase-B, standalone/sealed, or
    /// missing/invalid.
    pub fn peer_identity(&self, peer: &Ed25519PublicKey) -> Option<PeerIdentityView> {
        if self.is_stopped()
            || self.is_self_revoked()
            || self.is_unverified_fail_closed()
            || self.frozen.load(Ordering::Acquire)
            || self.pending_delete.load(Ordering::Acquire)
        {
            return None;
        }
        let guard = self.peer_identities.load();
        guard.get(peer).filter(|v| v.is_valid()).cloned()
    }

    /// Returns a lock-free snapshot of the current read-only [`PeerIdentityMap`].
    pub fn peer_identities_snapshot(&self) -> Arc<PeerIdentityMap> {
        self.peer_identities.load_full()
    }

    /// Atomically clears the read-only [`PeerIdentityMap`] to empty.
    pub(super) fn clear_peer_identities(&self) {
        self.peer_identities.store(Arc::new(HashMap::new()));
    }

    /// Atomically removes every `pk` in `kicked` from [`Self::peer_identities`].
    pub(super) fn prune_peer_identities(&self, kicked: &[Ed25519PublicKey]) {
        if kicked.is_empty() {
            return;
        }
        let cur = self.peer_identities.load();
        if cur.is_empty() || !kicked.iter().any(|pk| cur.contains_key(pk)) {
            return;
        }
        let mut next = (**cur).clone();
        for pk in kicked {
            next.remove(pk);
        }
        self.peer_identities.store(Arc::new(next));
    }

    /// Atomically replaces the read-only [`PeerIdentityMap`] for directory-only refreshes
    /// (e.g. `hogman member rename`, `hogman pen upgrade-format`, `hogman member restore`),
    /// intersecting strictly against live Layer-0 active devices and clearing fail-closed
    /// when stopped, revoked, frozen, or pending deletion.
    pub async fn update_peer_identities(&self, identities: PeerIdentityMap) {
        let runtime = self.state.read().await;
        if self.is_stopped()
            || self.is_self_revoked()
            || self.is_unverified_fail_closed()
            || runtime.state.is_frozen()
            || runtime.state.is_pending_delete()
            || !runtime.state.is_host_active(&self.host_pubkey)
        {
            self.clear_peer_identities();
            return;
        }
        let filtered = filter_peer_identities_for_state(&runtime.state, identities);
        self.peer_identities.store(Arc::new(filtered));
    }

    /// Returns `true` if this controller has been marked stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Returns a token cancelled immediately if this host itself is revoked or fails closed.
    pub fn self_revoked_token(&self) -> CancellationToken {
        self.self_revoked_cancel.clone()
    }

    /// Subscribes to signed [`RevocationAck`] receipts emitted after applying log entries.
    pub fn subscribe_acks(&self) -> broadcast::Receiver<RevocationAck> {
        self.ack_tx.subscribe()
    }

    /// Subscribes to monotonic state revision notifications bumped whenever a verified
    /// Layer-0 log entry is successfully applied.
    pub fn subscribe_state_rev(&self) -> watch::Receiver<u64> {
        self.state_rev_tx.subscribe()
    }

    /// Returns the `hogman-registry` watch liveness tracker (`#4680` §3).
    pub fn registry_watch_freshness(&self) -> &Arc<RegistryWatchFreshness> {
        &self.registry_watch_freshness
    }

    /// Finds the active, non-expired, locally proof-verified Layer-0 [`CertGrant`]
    /// authorizing this host (`self.host_pubkey`) for `scope` at `now_unix`.
    ///
    /// Performs a zero-network preflight against `AuthorityState` (verifying
    /// `state.acme_grant_proof_bundle(&grant.grant_id).is_ok()`), returning the valid grant
    /// with the largest `expires_at_unix`.
    pub async fn find_active_cert_grant_for_scope(
        &self,
        scope: &ShareScope,
        now_unix: i64,
    ) -> Option<CertGrant> {
        if self.is_self_revoked() || self.is_unverified_fail_closed() || self.is_stopped() {
            return None;
        }
        let runtime = self.state.read().await;
        find_active_cert_grant_in_state(&runtime.state, &self.host_pubkey, scope, now_unix)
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

    /// Returns whether the pen is currently in a `DeletePen` pending-deletion grace window.
    pub async fn is_pending_delete(&self) -> bool {
        self.state.read().await.state.is_pending_delete()
    }

    /// Checks whether `peer` is currently authorized for `scope` against `AuthorityState`.
    fn check_peer_scope_locked(
        &self,
        state: &AuthorityState,
        peer: &Ed25519PublicKey,
        scope: AclScope,
    ) -> Result<()> {
        if self.is_stopped() {
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }
        if self.is_unverified_fail_closed() {
            return Err(HostdError::Forbidden(
                "hostd failed closed due to unverified authority state".to_owned(),
            ));
        }
        if self.is_self_revoked() || !state.is_host_active(&self.host_pubkey) {
            return Err(HostdError::Forbidden(
                "hostd is quarantined (not an active server)".to_owned(),
            ));
        }
        if state.is_frozen() {
            return Err(HostdError::Forbidden(
                "pen is frozen due to active-epoch equivocation".to_owned(),
            ));
        }
        if state.is_pending_delete() {
            return Err(HostdError::Forbidden("pen is pending deletion".to_owned()));
        }
        if state.revoked_pubkeys().contains(peer) {
            return Err(HostdError::Forbidden(
                "peer key has been revoked".to_owned(),
            ));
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
        let _ = scope;
        Ok(())
    }

    /// Registers a per-`(peer, scope)` `CancellationToken` **BEFORE** checking ACL so a
    /// concurrent kick can never race past registration.
    pub async fn register_and_authorize(
        self: &Arc<Self>,
        peer: Ed25519PublicKey,
        scope: AclScope,
    ) -> Result<SessionCancellationGuard> {
        if self.is_stopped() {
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }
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

        // Step 3: Fail closed if ACL denied OR if a concurrent kick/stop already fired!
        if let Err(err) = auth_result {
            session.cancel_and_abort();
            self.unregister_session(peer, scope, session_id);
            return Err(err);
        }
        if self.is_stopped() {
            session.cancel_and_abort();
            self.unregister_session(peer, scope, session_id);
            return Err(HostdError::Forbidden("host stopped".to_owned()));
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
        if self.is_stopped() {
            closer.close_connection(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }
        let conn_id = self.next_id.fetch_add(1, Ordering::Relaxed);

        // Step 1: Register connection handle BEFORE reading AuthorityState!
        let bucket = self.connections.entry(peer).or_default();
        bucket.insert(conn_id, Arc::clone(&closer));
        drop(bucket);

        // Step 2: Check Root-Pen authorization.
        let (auth_result, close_code, close_reason) = {
            let runtime = self.state.read().await;
            let res = self.check_peer_scope_locked(&runtime.state, &peer, AclScope::RootPen);
            let (code, reason): (u32, &[u8]) = if self.is_stopped() {
                (HOSTD_CLOSE_CODE_REVOKED, b"host stopped")
            } else if self.is_unverified_fail_closed() {
                (HOSTD_CLOSE_CODE_REVOKED, b"unverified authority state")
            } else if self.is_self_revoked() || !runtime.state.is_host_active(&self.host_pubkey) {
                (HOSTD_CLOSE_CODE_REVOKED, b"unauthorized peer")
            } else if runtime.state.is_frozen() {
                (HOSTD_CLOSE_CODE_FROZEN, b"pen frozen due to equivocation")
            } else if runtime.state.is_pending_delete() {
                (HOSTD_CLOSE_CODE_PENDING_DELETE, b"pen pending deletion")
            } else {
                (HOSTD_CLOSE_CODE_REVOKED, b"unauthorized peer")
            };
            (res, code, reason)
        };

        if let Err(err) = auth_result {
            self.unregister_connection(peer, conn_id);
            closer.close_connection(close_code, close_reason);
            return Err(err);
        }
        if self.is_stopped() {
            self.unregister_connection(peer, conn_id);
            closer.close_connection(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
            return Err(HostdError::Forbidden("host stopped".to_owned()));
        }

        Ok(PeerConnectionGuard {
            controller: Arc::clone(self),
            peer,
            conn_id,
        })
    }

    pub(super) fn unregister_session(
        &self,
        peer: Ed25519PublicKey,
        scope: AclScope,
        session_id: u64,
    ) {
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

    pub(super) fn unregister_connection(&self, peer: Ed25519PublicKey, conn_id: u64) {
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
    pub(super) async fn persist_current_state_if_configured(&self) -> Result<()> {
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
}

/// Pure Layer-0 preflight helper returning the active, non-expired, proof-verified
/// [`CertGrant`] authorizing `host_pubkey` for `scope` at `now_unix` (with the largest
/// `expires_at_unix`).
pub fn find_active_cert_grant_in_state(
    state: &AuthorityState,
    host_pubkey: &Ed25519PublicKey,
    _scope: &ShareScope,
    now_unix: i64,
) -> Option<CertGrant> {
    if state.is_frozen() || state.is_pending_delete() || !state.is_host_active(host_pubkey) {
        return None;
    }

    state
        .active_grants()
        .values()
        .filter(|grant| {
            grant.host_pubkey == *host_pubkey
                && grant.expires_at_unix > now_unix
                && state.acme_grant_proof_bundle(&grant.grant_id).is_ok()
        })
        .max_by_key(|grant| (grant.expires_at_unix, grant.grant_id))
        .cloned()
}
