//! Receiver offer manager, DoS bounds, aggregate disk headroom reservation, Accept-time
//! TOCTOU re-checks, and revocation/rotation staging purge ([`PenTransferManager`]).
//!
//! Plugs directly into [`crate::daemon::inbound_router::PenInboundRouter`] via
//! [`SendConnectionHandler`].

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::bail;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_net::game::is_direct_selected;
use hogman_net::send::{
    DeclineReason, OfferDecision, SEND_CLOSE_CODE_CANCELLED, SEND_CLOSE_CODE_DISABLED,
    SEND_CLOSE_CODE_REVOKED, TransferOffer, derive_send_resume_key, promote_send_receive_window,
};
use hogman_net::transport::PeerConnection;

use crate::daemon::{DaemonEvent, DaemonEventBus, InboundSendContext, SendConnectionHandler};

use super::receiver::{ReceiveBodyParams, ReceiveCompletedOutcome, receive_transfer_body};
use super::sender::decline_reason_str;
use super::{
    MAX_CONCURRENT_SEND_RECEIVE, MAX_PENDING_OFFERS_PER_PEER, MAX_PENDING_OFFERS_PER_PEN,
    OFFER_TTL, POST_DECLINE_COOLDOWN, PendingOfferSummary, ResumablePartialSummary,
    SEND_MIN_FREE_DISK_HEADROOM_BYTES, STAGING_DIR_PREFIX, STAGING_RETENTION_SECS,
    SendStagingIndexEntry, TransferIpcStreamEvent, available_disk_bytes_fd, clean_partials_in_dir,
    list_partials_in_dir, load_send_staging_index, open_validated_receive_dir,
    peer_short_fingerprint, save_send_staging_index, sweep_expired_partials_in_dir,
    transfer_kind_str, unix_now_secs,
};

const OFFER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolved metadata returned by [`SendAuthorityChecker`] for one authorized active peer in a pen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedSendPeerMeta {
    pub pen_slug: String,
    pub owner_epoch: u64,
    pub sender_handle: Option<String>,
    pub sender_device_name: Option<String>,
}

/// Pluggable Layer-0 authority & pen-metadata checker invoked at BOTH offer arrival AND
/// Accept time (`@swinherd` `#6272` Accept-time TOCTOU re-check!).
pub trait SendAuthorityChecker: fmt::Debug + Send + Sync + 'static {
    /// Returns `Some(AuthorizedSendPeerMeta)` iff:
    /// - the pen is active, non-frozen, and non-pending-delete,
    /// - the local device is active and non-revoked in Layer-0 `AuthorityState`, AND
    /// - `sender_peer_id` is active, non-revoked, != local device, and meets `min_sig_alg`.
    fn verify_sender_authorized(
        &self,
        group_id: &GroupId,
        sender_peer_id: &Ed25519PublicKey,
    ) -> Option<AuthorizedSendPeerMeta>;
}

/// RAII reservation guard tracking aggregate `in_flight_reserved_bytes` across all
/// concurrent active receives (`@shepherd` `#6271` #3 & `@swinherd` `#6272`).
#[derive(Debug)]
pub struct DiskReservationGuard {
    shared_reserved: Arc<Mutex<u64>>,
    reserved: u64,
}

impl DiskReservationGuard {
    /// Atomically verifies `available_bytes >= current_in_flight + needed_bytes + headroom`
    /// and reserves `needed_bytes` inside `shared_reserved`.
    pub fn try_reserve(
        shared_reserved: Arc<Mutex<u64>>,
        available_bytes: u64,
        needed_bytes: u64,
        headroom_bytes: u64,
    ) -> anyhow::Result<Self> {
        let mut guard = shared_reserved.lock().unwrap_or_else(|e| e.into_inner());
        let required = guard
            .saturating_add(needed_bytes)
            .saturating_add(headroom_bytes);
        if available_bytes < required {
            bail!(
                "insufficient free disk space (available {} bytes, need {} bytes including {} MiB headroom and {} bytes reserved by concurrent receives)",
                available_bytes,
                required,
                headroom_bytes / (1024 * 1024),
                *guard
            );
        }
        *guard = guard.saturating_add(needed_bytes);
        Ok(Self {
            shared_reserved: Arc::clone(&shared_reserved),
            reserved: needed_bytes,
        })
    }

    /// Updates this transfer's reservation (e.g. subtracting already-verified resumed bytes)
    /// and returns the new aggregate `in_flight_reserved_bytes` across all active receives.
    pub fn update_reserved(&mut self, new_needed: u64) -> u64 {
        let mut guard = self
            .shared_reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_sub(self.reserved).saturating_add(new_needed);
        self.reserved = new_needed;
        *guard
    }
}

impl Drop for DiskReservationGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            let mut guard = self
                .shared_reserved
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = guard.saturating_sub(self.reserved);
            self.reserved = 0;
        }
    }
}

enum OfferAction {
    Accept {
        dest_dir: PathBuf,
        progress_tx: mpsc::UnboundedSender<TransferIpcStreamEvent>,
        result_tx: oneshot::Sender<Result<ReceiveCompletedOutcome, String>>,
        receive_permit: OwnedSemaphorePermit,
    },
    Decline {
        reason: DeclineReason,
    },
}

struct PendingOfferEntry {
    group_id: GroupId,
    pen_slug: String,
    sender_peer_id: Ed25519PublicKey,
    sender_handle: Option<String>,
    sender_device_name: Option<String>,
    offer: TransferOffer,
    expires_at_instant: Instant,
    expires_at_unix: i64,
    action_tx: Option<oneshot::Sender<OfferAction>>,
    cancel: CancellationToken,
}

struct ActiveReceiveEntry {
    group_id: GroupId,
    sender_peer_id: Ed25519PublicKey,
    cancel: CancellationToken,
}

#[derive(Default)]
struct ManagerState {
    pending_offers: HashMap<[u8; 16], PendingOfferEntry>,
    decline_cooldowns: HashMap<(GroupId, Ed25519PublicKey), Instant>,
    active_receives: HashMap<[u8; 16], ActiveReceiveEntry>,
}

/// Daemon-wide P2P file/folder transfer manager enforcing DoS bounds, Accept-time TOCTOU
/// re-checks, aggregate disk headroom accounting, and revocation/rotation cleanup.
pub struct PenTransferManager {
    state_dir: PathBuf,
    event_bus: DaemonEventBus,
    authority: Arc<dyn SendAuthorityChecker>,
    state: Mutex<ManagerState>,
    in_flight_reserved_bytes: Arc<Mutex<u64>>,
    staging_index_lock: Mutex<()>,
    receive_slots: Arc<Semaphore>,
    offer_ttl: Duration,
    decline_cooldown: Duration,
    min_disk_headroom_bytes: u64,
    /// Optional test override for `available_disk_bytes_fd` to test headroom exhaustion cleanly.
    #[cfg(test)]
    test_available_disk_bytes_override: Mutex<Option<u64>>,
}

impl fmt::Debug for PenTransferManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let reserved = *self
            .in_flight_reserved_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        f.debug_struct("PenTransferManager")
            .field("state_dir", &self.state_dir)
            .field("pending_offers", &st.pending_offers.len())
            .field("active_receives", &st.active_receives.len())
            .field("in_flight_reserved_bytes", &reserved)
            .finish()
    }
}

impl PenTransferManager {
    /// Creates a new [`PenTransferManager`] with production DoS and headroom bounds.
    pub fn new(
        state_dir: PathBuf,
        event_bus: DaemonEventBus,
        authority: Arc<dyn SendAuthorityChecker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state_dir,
            event_bus,
            authority,
            state: Mutex::new(ManagerState::default()),
            in_flight_reserved_bytes: Arc::new(Mutex::new(0)),
            staging_index_lock: Mutex::new(()),
            receive_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_SEND_RECEIVE)),
            offer_ttl: OFFER_TTL,
            decline_cooldown: POST_DECLINE_COOLDOWN,
            min_disk_headroom_bytes: SEND_MIN_FREE_DISK_HEADROOM_BYTES,
            #[cfg(test)]
            test_available_disk_bytes_override: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub fn set_test_available_disk_bytes_override(&self, bytes: Option<u64>) {
        *self
            .test_available_disk_bytes_override
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = bytes;
    }

    #[cfg(test)]
    pub fn current_in_flight_reserved_bytes(&self) -> u64 {
        *self
            .in_flight_reserved_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub fn reserve_disk_for_test(&self, bytes: u64) -> anyhow::Result<DiskReservationGuard> {
        let avail = self
            .test_available_disk_bytes_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or(u64::MAX / 2);
        DiskReservationGuard::try_reserve(
            Arc::clone(&self.in_flight_reserved_bytes),
            avail,
            bytes,
            self.min_disk_headroom_bytes,
        )
    }

    fn effective_available_disk_bytes(&self, dir: &cap_std::fs::Dir) -> anyhow::Result<u64> {
        #[cfg(test)]
        if let Some(override_bytes) = *self
            .test_available_disk_bytes_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Ok(override_bytes);
        }
        available_disk_bytes_fd(dir)
    }

    /// Lists live pending incoming offers AND resumable `.hogman-part-*` partials.
    pub fn list_offers_and_partials(
        &self,
        group_filter: Option<&GroupId>,
        dest_dir_scan: Option<&Path>,
    ) -> (Vec<PendingOfferSummary>, Vec<ResumablePartialSummary>) {
        let now_inst = Instant::now();
        let now_unix = unix_now_secs();
        let group_filter_hex = group_filter.map(GroupId::to_hex);

        let mut offers = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_offers
                .retain(|_, entry| entry.expires_at_instant > now_inst && !entry.cancel.is_cancelled());
            for (tid, entry) in &st.pending_offers {
                if let Some(gf) = group_filter
                    && &entry.group_id != gf
                {
                    continue;
                }
                let rem = entry
                    .expires_at_instant
                    .saturating_duration_since(now_inst)
                    .as_secs();
                offers.push(PendingOfferSummary {
                    pen_slug: entry.pen_slug.clone(),
                    group_id: entry.group_id.to_hex(),
                    transfer_id: hex::encode(tid),
                    sender_peer_id: entry.sender_peer_id.to_hex(),
                    sender_handle: entry.sender_handle.clone(),
                    sender_device_name: entry.sender_device_name.clone(),
                    sender_fingerprint: peer_short_fingerprint(&entry.sender_peer_id),
                    kind: transfer_kind_str(entry.offer.kind).to_owned(),
                    root_name: entry.offer.root_name.clone(),
                    file_count: entry.offer.file_count,
                    empty_dir_count: entry.offer.empty_dir_count,
                    total_bytes: entry.offer.total_bytes,
                    expires_at_unix: entry.expires_at_unix,
                    remaining_ttl_secs: rem,
                });
            }
        }
        offers.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));

        // Gather resumable partials from `send_staging.json` (verifying they still exist via cap-std)
        // plus optional `dest_dir_scan`.
        let mut by_key: HashMap<String, ResumablePartialSummary> = HashMap::new();
        let indexed_dirs: Vec<PathBuf> = {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let idx = load_send_staging_index(&self.state_dir);
            let mut dirs = Vec::new();
            for entry in idx.entries {
                if let Some(ref gf) = group_filter_hex
                    && !entry.group_id.eq_ignore_ascii_case(gf)
                {
                    continue;
                }
                if !dirs.contains(&entry.dest_dir) {
                    dirs.push(entry.dest_dir);
                }
            }
            dirs
        };

        let mut scan_dirs = indexed_dirs;
        if let Some(d) = dest_dir_scan {
            let pb = d.to_path_buf();
            if !scan_dirs.contains(&pb) {
                scan_dirs.push(pb);
            }
        }
        for dir_path in scan_dirs {
            if let Ok(cap_dir) = open_validated_receive_dir(&dir_path, &self.state_dir) {
                let _ = sweep_expired_partials_in_dir(&cap_dir, now_unix);
                for p in list_partials_in_dir(
                    &cap_dir,
                    &dir_path,
                    group_filter_hex.as_deref(),
                    now_unix,
                ) {
                    by_key.insert(p.resume_key.clone(), p);
                }
            }
        }
        let mut partials: Vec<ResumablePartialSummary> = by_key.into_values().collect();
        partials.sort_by(|a, b| a.resume_key.cmp(&b.resume_key));

        (offers, partials)
    }

    /// Resolves a full 32-hex `transfer_id` or unambiguous `>= 8`-hex prefix among pending offers.
    pub fn resolve_pending_transfer_id(
        &self,
        group_filter: Option<&GroupId>,
        raw_id: &str,
    ) -> anyhow::Result<([u8; 16], GroupId)> {
        let trimmed = raw_id.trim().to_ascii_lowercase();
        if trimmed.len() < 8
            || trimmed.len() > 32
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!(
                "invalid transfer ID {:?}: expected a 32-hex ID or unambiguous >= 8-hex prefix",
                raw_id
            );
        }
        let now_inst = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending_offers
            .retain(|_, entry| entry.expires_at_instant > now_inst && !entry.cancel.is_cancelled());
        let matches: Vec<([u8; 16], GroupId)> = st
            .pending_offers
            .iter()
            .filter(|(tid, entry)| {
                group_filter.is_none_or(|gf| &entry.group_id == gf)
                    && hex::encode(tid).starts_with(&trimmed)
            })
            .map(|(tid, entry)| (*tid, entry.group_id))
            .collect();
        match matches.len() {
            0 => bail!("no pending incoming transfer matching '{trimmed}'"),
            1 => Ok(matches[0]),
            n => bail!(
                "transfer ID prefix '{trimmed}' is ambiguous ({n} matching pending transfers); pass a longer prefix or full 32-hex ID"
            ),
        }
    }

    /// Accepts a pending transfer offer, performing Accept-time TOCTOU re-checks inside the
    /// inbound connection task before promoting the receive window and streaming progress back.
    pub async fn accept_offer(
        &self,
        group_id: GroupId,
        transfer_id_raw: &str,
        dest_dir: PathBuf,
        progress_tx: mpsc::UnboundedSender<TransferIpcStreamEvent>,
    ) -> anyhow::Result<ReceiveCompletedOutcome> {
        let (tid, matched_gid) = self.resolve_pending_transfer_id(Some(&group_id), transfer_id_raw)?;
        if matched_gid != group_id {
            bail!("pending transfer does not belong to the selected pen");
        }

        let Ok(receive_permit) = Arc::clone(&self.receive_slots).try_acquire_owned() else {
            bail!(
                "maximum concurrent incoming transfers reached ({MAX_CONCURRENT_SEND_RECEIVE}); wait for an active receive to complete"
            );
        };

        // Pre-validate dest_dir before handing over to the connection task (which will STILL
        // re-verify at Accept time to prevent any TOCTOU!).
        let _ = open_validated_receive_dir(&dest_dir, &self.state_dir)?;

        let (result_tx, result_rx) = oneshot::channel();
        let action_tx = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = st.pending_offers.get_mut(&tid) else {
                bail!("pending transfer expired or was removed");
            };
            if entry.expires_at_instant <= Instant::now() {
                st.pending_offers.remove(&tid);
                bail!("pending transfer expired");
            }
            let Some(tx) = entry.action_tx.take() else {
                bail!("pending transfer was already accepted or declined");
            };
            tx
        };

        if action_tx
            .send(OfferAction::Accept {
                dest_dir,
                progress_tx,
                result_tx,
                receive_permit,
            })
            .is_err()
        {
            bail!("incoming transfer connection closed before accept could be delivered");
        }

        match result_rx.await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(err_msg)) => bail!("{err_msg}"),
            Err(_) => bail!("incoming transfer aborted unexpectedly"),
        }
    }

    /// Explicitly declines a pending offer, starts the `30 s` post-decline cooldown for that
    /// sender, and immediately deletes any paused `.hogman-part-*` staging dir for it.
    pub fn decline_offer(&self, group_id: GroupId, transfer_id_raw: &str) -> anyhow::Result<String> {
        let (tid, matched_gid) = self.resolve_pending_transfer_id(Some(&group_id), transfer_id_raw)?;
        if matched_gid != group_id {
            bail!("pending transfer does not belong to the selected pen");
        }
        let (action_tx, sender_pk, root_name, total_bytes, manifest_blake3) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(mut entry) = st.pending_offers.remove(&tid) else {
                bail!("pending transfer already expired or handled");
            };
            st.decline_cooldowns.insert(
                (entry.group_id, entry.sender_peer_id),
                Instant::now() + self.decline_cooldown,
            );
            (
                entry.action_tx.take(),
                entry.sender_peer_id,
                entry.offer.root_name.clone(),
                entry.offer.total_bytes,
                entry.offer.manifest_blake3,
            )
        };
        if let Some(tx) = action_tx {
            let _ = tx.send(OfferAction::Decline {
                reason: DeclineReason::UserDeclined,
            });
        }
        let legacy_key = derive_send_resume_key(
            group_id.as_bytes(),
            sender_pk.as_bytes(),
            &manifest_blake3,
        );
        self.delete_tracked_staging_by_key(&hex::encode(legacy_key));
        self.delete_tracked_staging_matching_offer(&group_id, &sender_pk, &root_name, total_bytes);
        Ok(hex::encode(tid))
    }

    /// Clears all unaccepted pending offers for a pen (e.g. on `hogman receive disable`).
    pub fn clear_pending_offers_for_pen(&self, group_id: &GroupId) -> usize {
        let mut to_cancel = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<[u8; 16]> = st
                .pending_offers
                .iter()
                .filter(|(_, e)| &e.group_id == group_id)
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                if let Some(entry) = st.pending_offers.remove(&k) {
                    to_cancel.push(entry);
                }
            }
        }
        let count = to_cancel.len();
        for mut entry in to_cancel {
            if let Some(tx) = entry.action_tx.take() {
                let _ = tx.send(OfferAction::Decline {
                    reason: DeclineReason::UserDeclined,
                });
            }
            entry.cancel.cancel();
        }
        count
    }

    /// Deletes interrupted `.hogman-part-*` partials safely via `cap-std` confinement.
    pub fn clean_partials(
        &self,
        group_filter: Option<&GroupId>,
        dest_dir_override: Option<&Path>,
    ) -> anyhow::Result<usize> {
        let group_hex = group_filter.map(GroupId::to_hex);
        let mut dirs_to_clean: HashSet<PathBuf> = HashSet::new();
        if let Some(d) = dest_dir_override {
            let cap_dir = open_validated_receive_dir(d, &self.state_dir)?;
            let removed = clean_partials_in_dir(&cap_dir, group_hex.as_deref(), None);
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = load_send_staging_index(&self.state_dir);
            idx.entries.retain(|e| {
                let dir_match = e.dest_dir == d;
                let grp_match = group_hex
                    .as_deref()
                    .is_none_or(|g| e.group_id.eq_ignore_ascii_case(g));
                !(dir_match && grp_match)
            });
            let _ = save_send_staging_index(&self.state_dir, &idx);
            return Ok(removed);
        }

        let entries_snapshot = {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            load_send_staging_index(&self.state_dir).entries
        };
        for e in &entries_snapshot {
            if group_hex
                .as_deref()
                .is_none_or(|g| e.group_id.eq_ignore_ascii_case(g))
            {
                dirs_to_clean.insert(e.dest_dir.clone());
            }
        }
        if let Ok(default_dl) = super::resolve_default_receive_dir_path()
            && default_dl.is_dir()
        {
            dirs_to_clean.insert(default_dl);
        }

        let mut total_removed = 0usize;
        for dir_path in dirs_to_clean {
            if let Ok(cap_dir) = open_validated_receive_dir(&dir_path, &self.state_dir) {
                total_removed += clean_partials_in_dir(&cap_dir, group_hex.as_deref(), None);
            }
        }

        {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = load_send_staging_index(&self.state_dir);
            idx.entries.retain(|e| {
                !group_hex
                    .as_deref()
                    .is_none_or(|g| e.group_id.eq_ignore_ascii_case(g))
            });
            let _ = save_send_staging_index(&self.state_dir, &idx);
        }

        Ok(total_removed)
    }

    /// Sweeps expired (`> 24 h`) `.hogman-part-*` staging directories across all tracked
    /// destination directories and prunes `send_staging.json`.
    pub fn sweep_all_expired_partials(&self) -> usize {
        let now_unix = unix_now_secs();
        let dirs: HashSet<PathBuf> = {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            load_send_staging_index(&self.state_dir)
                .entries
                .into_iter()
                .map(|e| e.dest_dir)
                .collect()
        };
        let mut removed = 0usize;
        for dir_path in dirs {
            if let Ok(cap_dir) = open_validated_receive_dir(&dir_path, &self.state_dir) {
                removed += sweep_expired_partials_in_dir(&cap_dir, now_unix);
            }
        }
        {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = load_send_staging_index(&self.state_dir);
            idx.entries.retain(|e| {
                let anchor = e.updated_at_unix.max(e.created_at_unix);
                now_unix.saturating_sub(anchor) <= STAGING_RETENTION_SECS
            });
            let _ = save_send_staging_index(&self.state_dir, &idx);
        }
        removed
    }

    fn upsert_staging_index_entry(&self, entry: SendStagingIndexEntry) {
        let _lk = self
            .staging_index_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut idx = load_send_staging_index(&self.state_dir);
        idx.version = 1;
        idx.entries.retain(|e| e.resume_key != entry.resume_key);
        idx.entries.push(entry);
        let _ = save_send_staging_index(&self.state_dir, &idx);
    }

    fn remove_staging_index_entry(&self, resume_key_hex: &str) {
        let _lk = self
            .staging_index_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut idx = load_send_staging_index(&self.state_dir);
        let before = idx.entries.len();
        idx.entries.retain(|e| e.resume_key != resume_key_hex);
        if idx.entries.len() != before {
            let _ = save_send_staging_index(&self.state_dir, &idx);
        }
    }

    fn delete_tracked_staging_by_key(&self, resume_key_hex: &str) {
        let matching_dirs: Vec<PathBuf> = {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = load_send_staging_index(&self.state_dir);
            let mut dirs = Vec::new();
            idx.entries.retain(|e| {
                if e.resume_key == resume_key_hex {
                    dirs.push(e.dest_dir.clone());
                    false
                } else {
                    true
                }
            });
            let _ = save_send_staging_index(&self.state_dir, &idx);
            dirs
        };
        let dir_name = format!("{STAGING_DIR_PREFIX}{resume_key_hex}");
        for dest_dir in matching_dirs {
            if let Ok(cap_dir) = open_validated_receive_dir(&dest_dir, &self.state_dir) {
                let _ = cap_dir.remove_dir_all(&dir_name);
            }
        }
    }

    fn delete_tracked_staging_matching_offer(
        &self,
        group_id: &GroupId,
        sender_pk: &Ed25519PublicKey,
        root_name: &str,
        total_bytes: u64,
    ) {
        let gid_hex = group_id.to_hex();
        let sender_hex = sender_pk.to_hex();
        let victims: Vec<(PathBuf, String)> = {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = load_send_staging_index(&self.state_dir);
            let mut removed = Vec::new();
            idx.entries.retain(|e| {
                if e.group_id.eq_ignore_ascii_case(&gid_hex)
                    && e.sender_peer_id.eq_ignore_ascii_case(&sender_hex)
                    && e.root_name == root_name
                    && e.total_bytes == total_bytes
                {
                    removed.push((e.dest_dir.clone(), e.resume_key.clone()));
                    false
                } else {
                    true
                }
            });
            let _ = save_send_staging_index(&self.state_dir, &idx);
            removed
        };
        for (dest_dir, resume_key) in victims {
            if let Ok(cap_dir) = open_validated_receive_dir(&dest_dir, &self.state_dir) {
                let _ = cap_dir.remove_dir_all(format!("{STAGING_DIR_PREFIX}{resume_key}"));
            }
        }
    }

    /// Immediately deletes all tracked active AND paused `.hogman-part-*` staging dirs belonging
    /// to `(group_id, optional sender_peer_id)` strictly via `cap-std` confinement.
    fn purge_tracked_staging_for_revocation(
        &self,
        group_id: &GroupId,
        sender_peer_id: Option<&Ed25519PublicKey>,
    ) {
        let gid_hex = group_id.to_hex();
        let sender_hex = sender_peer_id.map(Ed25519PublicKey::to_hex);

        let to_purge: Vec<(PathBuf, String)> = {
            let _lk = self
                .staging_index_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = load_send_staging_index(&self.state_dir);
            let mut victims = Vec::new();
            idx.entries.retain(|e| {
                let matches_gid = e.group_id.eq_ignore_ascii_case(&gid_hex);
                let matches_sender = sender_hex
                    .as_deref()
                    .is_none_or(|s| e.sender_peer_id.eq_ignore_ascii_case(s));
                if matches_gid && matches_sender {
                    victims.push((e.dest_dir.clone(), e.resume_key.clone()));
                    false
                } else {
                    true
                }
            });
            let _ = save_send_staging_index(&self.state_dir, &idx);
            victims
        };

        for (dest_dir, resume_key) in to_purge {
            if let Ok(cap_dir) = open_validated_receive_dir(&dest_dir, &self.state_dir) {
                let dir_name = format!("{STAGING_DIR_PREFIX}{resume_key}");
                let _ = cap_dir.remove_dir_all(&dir_name);
                // Also clean any unindexed partials matching sender/group in that same confined dir.
                let _ = clean_partials_in_dir(
                    &cap_dir,
                    Some(&gid_hex),
                    sender_hex.as_deref(),
                );
            }
        }
    }
}

impl SendConnectionHandler for PenTransferManager {
    fn handle_send_connection(
        self: Arc<Self>,
        ctx: InboundSendContext,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let (mut direct_loss_rx, direct_abort) = ctx.direct_guard.into_parts();
            let _direct_abort_guard = AbortOnDrop(direct_abort);

            // 1. Verify Layer-0 authority & capture current pen metadata + owner_epoch.
            let Some(peer_meta) = self
                .authority
                .verify_sender_authorized(&ctx.group_id, &ctx.peer_pubkey)
            else {
                ctx.conn
                    .close(SEND_CLOSE_CODE_REVOKED, b"sender not authorized");
                return;
            };
            let pen_slug = peer_meta.pen_slug.clone();
            let group_id_hex = ctx.group_id.to_hex();
            let sender_peer_hex = ctx.peer_pubkey.to_hex();

            // 2. Accept control bi-stream and read TransferOffer (<= 16 KiB) with 256 KiB rx window.
            let bi_res = tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => {
                    ctx.conn.close(SEND_CLOSE_CODE_REVOKED, b"send cancelled");
                    return;
                }
                _ = &mut direct_loss_rx => {
                    ctx.conn.close(SEND_CLOSE_CODE_DISABLED, b"direct path lost");
                    return;
                }
                res = tokio::time::timeout(OFFER_READ_TIMEOUT, ctx.conn.inner().accept_bi()) => res,
            };
            let Ok(Ok((mut ctrl_send, mut ctrl_recv))) = bi_res else {
                ctx.conn.close(SEND_CLOSE_CODE_DISABLED, b"no offer stream");
                return;
            };

            let offer = match tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => {
                    ctx.conn.close(SEND_CLOSE_CODE_REVOKED, b"send cancelled");
                    return;
                }
                _ = &mut direct_loss_rx => {
                    return;
                }
                res = tokio::time::timeout(OFFER_READ_TIMEOUT, TransferOffer::read_from(&mut ctrl_recv)) => res,
            } {
                Ok(Ok(o)) => o,
                Ok(Err(_)) | Err(_) => {
                    let _ = OfferDecision::Decline {
                        reason: DeclineReason::InvalidOffer,
                    }
                    .write_to(&mut ctrl_send)
                    .await;
                    let _ = ctrl_send.finish();
                    ctx.conn.close(SEND_CLOSE_CODE_DISABLED, b"invalid offer");
                    return;
                }
            };

            let transfer_id = offer.transfer_id;
            let transfer_id_hex = hex::encode(transfer_id);

            // 3. Enforce offer-flood DoS bounds (1/peer, 4/pen, 30s post-decline cooldown, 300s TTL).
            let (action_tx, action_rx) = oneshot::channel::<OfferAction>();
            let now_inst = Instant::now();
            let now_unix = unix_now_secs();
            let expires_at_instant = now_inst + self.offer_ttl;
            let expires_at_unix = now_unix.saturating_add(self.offer_ttl.as_secs() as i64);

            let reject_reason: Option<DeclineReason> = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.pending_offers.retain(|_, e| {
                    e.expires_at_instant > now_inst && !e.cancel.is_cancelled()
                });
                st.decline_cooldowns.retain(|_, until| *until > now_inst);

                if st
                    .decline_cooldowns
                    .get(&(ctx.group_id, ctx.peer_pubkey))
                    .is_some_and(|until| *until > now_inst)
                {
                    Some(DeclineReason::RateLimited)
                } else if st.pending_offers.contains_key(&transfer_id)
                    || st.active_receives.contains_key(&transfer_id)
                {
                    Some(DeclineReason::InvalidOffer)
                } else if st
                    .pending_offers
                    .values()
                    .filter(|e| e.group_id == ctx.group_id && e.sender_peer_id == ctx.peer_pubkey)
                    .count()
                    >= MAX_PENDING_OFFERS_PER_PEER
                {
                    Some(DeclineReason::PeerLimit)
                } else if st
                    .pending_offers
                    .values()
                    .filter(|e| e.group_id == ctx.group_id)
                    .count()
                    >= MAX_PENDING_OFFERS_PER_PEN
                {
                    Some(DeclineReason::QueueFull)
                } else {
                    st.pending_offers.insert(
                        transfer_id,
                        PendingOfferEntry {
                            group_id: ctx.group_id,
                            pen_slug: pen_slug.clone(),
                            sender_peer_id: ctx.peer_pubkey,
                            sender_handle: peer_meta.sender_handle.clone(),
                            sender_device_name: peer_meta.sender_device_name.clone(),
                            offer: offer.clone(),
                            expires_at_instant,
                            expires_at_unix,
                            action_tx: Some(action_tx),
                            cancel: ctx.cancel.clone(),
                        },
                    );
                    None
                }
            };

            if let Some(reason) = reject_reason {
                let _ = OfferDecision::Decline { reason }
                    .write_to(&mut ctrl_send)
                    .await;
                let _ = ctrl_send.finish();
                self.event_bus.publish(DaemonEvent::TransferDeclined {
                    pen: pen_slug,
                    group_id: group_id_hex,
                    transfer_id: transfer_id_hex,
                    direction: "inbound".to_owned(),
                    reason: decline_reason_str(reason).to_owned(),
                });
                let _ = tokio::time::timeout(Duration::from_millis(500), ctx.conn.inner().closed())
                    .await;
                ctx.conn.close(SEND_CLOSE_CODE_DISABLED, b"offer rejected");
                return;
            }

            // 4. Emit host-only DaemonEvent::TransferOfferReceived (is_api_visible() == false).
            self.event_bus.publish(DaemonEvent::TransferOfferReceived {
                pen: pen_slug.clone(),
                group_id: group_id_hex.clone(),
                transfer_id: transfer_id_hex.clone(),
                sender_peer_id: sender_peer_hex.clone(),
                kind: transfer_kind_str(offer.kind).to_owned(),
                root_name: offer.root_name.clone(),
                file_count: offer.file_count,
                total_bytes: offer.total_bytes,
                expires_at_unix,
            });

            // 5. Wait up to 300s for explicit Accept/Decline while rx window stays clamped at 256 KiB!
            let action = tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => {
                    self.remove_pending_entry(&transfer_id);
                    ctx.conn.close(SEND_CLOSE_CODE_REVOKED, b"offer cancelled");
                    return;
                }
                _ = &mut direct_loss_rx => {
                    self.remove_pending_entry(&transfer_id);
                    self.event_bus.publish(DaemonEvent::TransferFailed {
                        pen: pen_slug,
                        group_id: group_id_hex,
                        transfer_id: transfer_id_hex,
                        direction: "inbound".to_owned(),
                        reason: "direct_loss".to_owned(),
                    });
                    return;
                }
                _ = ctx.conn.inner().closed() => {
                    self.remove_pending_entry(&transfer_id);
                    return;
                }
                _ = tokio::time::sleep(self.offer_ttl) => {
                    self.remove_pending_entry(&transfer_id);
                    let _ = OfferDecision::Decline {
                        reason: DeclineReason::Expired,
                    }
                    .write_to(&mut ctrl_send)
                    .await;
                    let _ = ctrl_send.finish();
                    self.event_bus.publish(DaemonEvent::TransferDeclined {
                        pen: pen_slug,
                        group_id: group_id_hex,
                        transfer_id: transfer_id_hex,
                        direction: "inbound".to_owned(),
                        reason: "expired".to_owned(),
                    });
                    ctx.conn.close(SEND_CLOSE_CODE_CANCELLED, b"offer expired");
                    return;
                }
                res = action_rx => match res {
                    Ok(a) => a,
                    Err(_) => {
                        self.remove_pending_entry(&transfer_id);
                        ctx.conn.close(SEND_CLOSE_CODE_CANCELLED, b"offer dropped");
                        return;
                    }
                }
            };

            self.remove_pending_entry(&transfer_id);

            match action {
                OfferAction::Decline { reason } => {
                    let _ = OfferDecision::Decline { reason }
                        .write_to(&mut ctrl_send)
                        .await;
                    let _ = ctrl_send.finish();
                    self.event_bus.publish(DaemonEvent::TransferDeclined {
                        pen: pen_slug,
                        group_id: group_id_hex,
                        transfer_id: transfer_id_hex,
                        direction: "inbound".to_owned(),
                        reason: decline_reason_str(reason).to_owned(),
                    });
                    let _ =
                        tokio::time::timeout(Duration::from_millis(500), ctx.conn.inner().closed())
                            .await;
                    ctx.conn.close(SEND_CLOSE_CODE_CANCELLED, b"offer declined");
                }
                OfferAction::Accept {
                    dest_dir,
                    progress_tx,
                    result_tx,
                    receive_permit,
                } => {
                    let _receive_permit = receive_permit;
                    // === ACCEPT-TIME TOCTOU RE-CHECKS (`@swinherd` `#6272`) ===
                    // 1. Re-verify sender is STILL active, non-revoked, and `owner_epoch` unchanged!
                    let Some(live_meta) = self
                        .authority
                        .verify_sender_authorized(&ctx.group_id, &ctx.peer_pubkey)
                    else {
                        let msg =
                            "sender peer was revoked or pen became unavailable before acceptance"
                                .to_owned();
                        let _ = OfferDecision::Decline {
                            reason: DeclineReason::UserDeclined,
                        }
                        .write_to(&mut ctrl_send)
                        .await;
                        ctx.conn.close(SEND_CLOSE_CODE_REVOKED, b"sender revoked");
                        self.event_bus.publish(DaemonEvent::TransferFailed {
                            pen: pen_slug,
                            group_id: group_id_hex,
                            transfer_id: transfer_id_hex,
                            direction: "inbound".to_owned(),
                            reason: "peer_revoked".to_owned(),
                        });
                        let _ = result_tx.send(Err(msg));
                        return;
                    };
                    if live_meta.owner_epoch != peer_meta.owner_epoch {
                        let msg =
                            "pen owner_epoch rotated while offer was pending; rejecting transfer"
                                .to_owned();
                        ctx.conn.close(SEND_CLOSE_CODE_REVOKED, b"owner rotated");
                        self.event_bus.publish(DaemonEvent::TransferFailed {
                            pen: pen_slug,
                            group_id: group_id_hex,
                            transfer_id: transfer_id_hex,
                            direction: "inbound".to_owned(),
                            reason: "pen_revoked".to_owned(),
                        });
                        let _ = result_tx.send(Err(msg));
                        return;
                    }

                    // 2. Re-verify direct IP path is STILL selected!
                    if !is_direct_selected(ctx.conn.inner()) {
                        let msg = "direct peer-to-peer path lost before accept".to_owned();
                        ctx.conn
                            .close(SEND_CLOSE_CODE_CANCELLED, b"direct path lost");
                        self.event_bus.publish(DaemonEvent::TransferFailed {
                            pen: pen_slug,
                            group_id: group_id_hex,
                            transfer_id: transfer_id_hex,
                            direction: "inbound".to_owned(),
                            reason: "direct_loss".to_owned(),
                        });
                        let _ = result_tx.send(Err(msg));
                        return;
                    }

                    // 3. Re-validate & open confined `cap_std::fs::Dir` + hard-link probe!
                    let cap_dest_dir = match open_validated_receive_dir(&dest_dir, &self.state_dir)
                    {
                        Ok(d) => d,
                        Err(err) => {
                            let msg = format!("{err}");
                            let _ = OfferDecision::Decline {
                                reason: DeclineReason::UserDeclined,
                            }
                            .write_to(&mut ctrl_send)
                            .await;
                            ctx.conn.close(SEND_CLOSE_CODE_CANCELLED, b"invalid dest");
                            let _ = result_tx.send(Err(msg));
                            return;
                        }
                    };

                    // 4. Auto-sweep expired > 24h partials in `<dest>` before checking free space.
                    let _ = sweep_expired_partials_in_dir(&cap_dest_dir, unix_now_secs());

                    // 5. Check aggregate free disk headroom & acquire DiskReservationGuard.
                    let avail_bytes = match self.effective_available_disk_bytes(&cap_dest_dir) {
                        Ok(b) => b,
                        Err(err) => {
                            let msg = format!("{err}");
                            ctx.conn.close(SEND_CLOSE_CODE_CANCELLED, b"statvfs failed");
                            let _ = result_tx.send(Err(msg));
                            return;
                        }
                    };
                    let mut disk_reservation = match DiskReservationGuard::try_reserve(
                        Arc::clone(&self.in_flight_reserved_bytes),
                        avail_bytes,
                        offer.total_bytes,
                        self.min_disk_headroom_bytes,
                    ) {
                        Ok(g) => g,
                        Err(err) => {
                            let msg = format!("{err}");
                            let _ = OfferDecision::Decline {
                                reason: DeclineReason::UserDeclined,
                            }
                            .write_to(&mut ctrl_send)
                            .await;
                            ctx.conn.close(SEND_CLOSE_CODE_CANCELLED, b"disk full");
                            self.event_bus.publish(DaemonEvent::TransferFailed {
                                pen: pen_slug,
                                group_id: group_id_hex,
                                transfer_id: transfer_id_hex,
                                direction: "inbound".to_owned(),
                                reason: "disk_full".to_owned(),
                            });
                            let _ = result_tx.send(Err(msg));
                            return;
                        }
                    };

                    // Register active receive so live revocation/rotation cancels it immediately.
                    let active_cancel = ctx.cancel.child_token();
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.active_receives.insert(
                            transfer_id,
                            ActiveReceiveEntry {
                                group_id: ctx.group_id,
                                sender_peer_id: ctx.peer_pubkey,
                                cancel: active_cancel.clone(),
                            },
                        );
                    }
                    let _active_guard = ActiveReceiveCleanupGuard {
                        manager: Arc::clone(&self),
                        transfer_id,
                    };

                    // 6. Promote QUIC receive window (`256 KiB -> 16 MiB`) STRICTLY AFTER all
                    //    ACL + DirectIp + Accept + confinement + free-space checks passed!
                    promote_send_receive_window(ctx.conn.inner());

                    // 7. Send OfferDecision::Accept on control bi-stream.
                    if let Err(err) = OfferDecision::Accept.write_to(&mut ctrl_send).await {
                        let msg = format!("failed sending OfferDecision::Accept: {err}");
                        let _ = result_tx.send(Err(msg));
                        return;
                    }

                    // 8. Run confined chunked verified receive & atomic commit!
                    let mgr_for_update = Arc::clone(&self);
                    let mgr_for_remove = Arc::clone(&self);
                    let res = receive_transfer_body(ReceiveBodyParams {
                        pen_slug: &pen_slug,
                        group_id: ctx.group_id,
                        sender_peer_id: ctx.peer_pubkey,
                        offer: &offer,
                        dest_dir: &cap_dest_dir,
                        dest_dir_path: &dest_dir,
                        conn: &ctx.conn,
                        ctrl_send: &mut ctrl_send,
                        ctrl_recv: &mut ctrl_recv,
                        direct_loss_rx: &mut direct_loss_rx,
                        cancel: &active_cancel,
                        disk_reservation: &mut disk_reservation,
                        event_bus: Some(&self.event_bus),
                        progress_tx: Some(&progress_tx),
                        on_staging_update: &move |entry| {
                            mgr_for_update.upsert_staging_index_entry(entry);
                        },
                        on_staging_remove: &move |key| {
                            mgr_for_remove.remove_staging_index_entry(key);
                        },
                    })
                    .await;

                    match res {
                        Ok(outcome) => {
                            let _ = result_tx.send(Ok(outcome));
                        }
                        Err(abort) => {
                            self.event_bus.publish(DaemonEvent::TransferFailed {
                                pen: pen_slug,
                                group_id: group_id_hex,
                                transfer_id: transfer_id_hex.clone(),
                                direction: "inbound".to_owned(),
                                reason: abort.reason_token.to_owned(),
                            });
                            let _ = progress_tx.send(TransferIpcStreamEvent::Failed {
                                transfer_id: transfer_id_hex,
                                reason: abort.reason_token.to_owned(),
                                message: abort.message.clone(),
                            });
                            let _ = result_tx.send(Err(abort.message));
                        }
                    }
                }
            }
        })
    }

    fn on_peer_revoked(&self, group_id: GroupId, peer_pubkey: Ed25519PublicKey) {
        debug!(
            group_id = %group_id.to_hex(),
            peer = %peer_pubkey.to_hex(),
            "purging pending offers, active receives, and paused partials for revoked peer"
        );
        let mut to_cancel = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let pending_keys: Vec<[u8; 16]> = st
                .pending_offers
                .iter()
                .filter(|(_, e)| e.group_id == group_id && e.sender_peer_id == peer_pubkey)
                .map(|(k, _)| *k)
                .collect();
            for k in pending_keys {
                if let Some(e) = st.pending_offers.remove(&k) {
                    to_cancel.push(e.cancel);
                }
            }
            for e in st.active_receives.values() {
                if e.group_id == group_id && e.sender_peer_id == peer_pubkey {
                    to_cancel.push(e.cancel.clone());
                }
            }
        }
        for c in to_cancel {
            c.cancel();
        }
        self.purge_tracked_staging_for_revocation(&group_id, Some(&peer_pubkey));
    }

    fn on_owner_rotated(&self, group_id: GroupId, new_owner_epoch: u64) {
        warn!(
            group_id = %group_id.to_hex(),
            new_owner_epoch,
            "owner rotated: purging all pending offers, active receives, and paused partials for pen"
        );
        self.purge_pen_state(&group_id);
    }

    fn on_pen_unavailable(&self, group_id: GroupId) {
        warn!(
            group_id = %group_id.to_hex(),
            "pen unavailable: purging all pending offers, active receives, and paused partials for pen"
        );
        self.purge_pen_state(&group_id);
    }
}

impl PenTransferManager {
    fn remove_pending_entry(&self, transfer_id: &[u8; 16]) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending_offers.remove(transfer_id);
    }

    fn purge_pen_state(&self, group_id: &GroupId) {
        let mut to_cancel = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let pending_keys: Vec<[u8; 16]> = st
                .pending_offers
                .iter()
                .filter(|(_, e)| &e.group_id == group_id)
                .map(|(k, _)| *k)
                .collect();
            for k in pending_keys {
                if let Some(e) = st.pending_offers.remove(&k) {
                    to_cancel.push(e.cancel);
                }
            }
            for e in st.active_receives.values() {
                if &e.group_id == group_id {
                    to_cancel.push(e.cancel.clone());
                }
            }
        }
        for c in to_cancel {
            c.cancel();
        }
        self.purge_tracked_staging_for_revocation(group_id, None);
    }
}

struct ActiveReceiveCleanupGuard {
    manager: Arc<PenTransferManager>,
    transfer_id: [u8; 16],
}

impl Drop for ActiveReceiveCleanupGuard {
    fn drop(&mut self) {
        let mut st = self
            .manager
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.active_receives.remove(&self.transfer_id);
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
