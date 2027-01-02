//! Headless, mobile-clean PO Box door polling, batch scanning, and approval session drivers.
//!
//! Zero TTY, clap, ratatui, or desktop-platform dependencies.
//!
//! Security invariants:
//! - `DoorScanMode::AutoApprove` NEVER auto-approves `DoorKind::AddOwnDevice` drops.
//! - `DoorScanMode::OwnDevice` uses strictly `sk_member` for fetch/sync/ack and invokes
//!   `unlock_owner` lazily ONLY AFTER `handler.decide` confirms a verified SAS match on an owner
//!   device, dropping `sk_owner` immediately after commit.
//! - `scan_doors_for_code_match` matches strictly via constant-time [`verify_typed_sas`] and fails
//!   closed on 0 or >1 matches.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::time::Duration;

use anyhow::bail;
use hogman_dag::pobox::{DoorKind, POBOX_ID_LEN};
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, GroupId,
    derive_pen_transport_key, normalize_member_handle,
};

use crate::ops::directory::{
    HydratedDirectory, load_or_hydrate_directory, reconcile_retired_handles_with_state,
};
use crate::ops::sync::sync_authority_state_from_registry;
use crate::ops::{load_or_init_master_seed, unix_now_secs};
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, HotKeychainStore, OwnerKeyVaultStore, PenClientRecord};

use super::workflow::{
    DropClassification, RetiredHandleInspection, classify_door_drop,
    door_close_may_need_owner_key, is_door_closed_error, is_local_pen_owner,
};
use super::{
    DoorDropsBatch, ForwardedDeviceAdd, OpenedPoboxDoor, PoboxApprovedDevice, VerifiedPoboxDrop,
    ack_pobox_door_drops, approve_pobox_join_drop, approve_pobox_owner_own_device_drop,
    backfill_join_drop_directory_if_missing, backfill_owner_own_device_directory_if_missing,
    fetch_and_verify_door_drops, forward_device_add_to_owner, resolve_auto_approve_handle,
    resolve_door_opener_key, verify_typed_sas,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorScanMode {
    OwnerAll,
    AutoApprove,
    VerifyJoin,
    OwnDevice { is_owner_device: bool, member_pk: Ed25519PublicKey },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorDropNotice {
    RejectAddOwnWantsHost { device_name: String },
    AlreadyRevoked { device_name: String, fingerprint: String },
    AlreadyActiveInDirectory { device_name: String, fingerprint: String },
    RejectInvalidHandle { handle: String, error: String },
    RetiredHandleBlocked { handle: String, error: String },
}

#[derive(Debug, Clone)]
pub struct ScannedDoorItem {
    pub door_id: [u8; POBOX_ID_LEN],
    pub close_door_after: bool,
    pub drop: VerifiedPoboxDrop,
    pub classification: DropClassification,
    pub own_handle: Option<String>,
    pub members_can_host: bool,
}

#[derive(Debug)]
pub struct ScannedDoorBatch {
    pub door_id: [u8; POBOX_ID_LEN],
    pub door_kind: DoorKind,
    pub close_door_after: bool,
    pub items: Vec<ScannedDoorItem>,
    pub auto_ack_ids: Vec<[u8; 32]>,
    pub invalid_count: usize,
    pub notices: Vec<DoorDropNotice>,
}

#[derive(Debug)]
pub enum DoorPollTick {
    Scanned(Box<ScannedDoorBatch>),
    DoorClosed,
    TransientError(anyhow::Error),
}

#[derive(Debug, Clone, Copy)]
pub struct DoorPollLoopConfig {
    pub max_approvals: usize,
    pub invalid_drop_ceiling: usize,
    pub poll_interval: Duration,
    pub ttl: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorLoopExit {
    MaxApprovalsReached,
    InvalidDropCeilingReached { invalid_drops_seen: usize },
    DoorClosedRemotely,
    TimedOut,
    Shutdown,
    StoppedByCallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorSessionOutcome {
    pub completed_count: usize,
    pub door_already_closed: bool,
    pub exit: DoorLoopExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeScanRole {
    Owner,
    Member,
}

#[derive(Clone)]
pub struct MatchedCodeDrop {
    pub door_id: [u8; POBOX_ID_LEN],
    pub close_door_after: bool,
    pub sk_opener: Ed25519SecretKey,
    pub drop: VerifiedPoboxDrop,
    pub classification: DropClassification,
}

impl fmt::Debug for MatchedCodeDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchedCodeDrop")
            .field("door_id", &hex::encode(self.door_id))
            .field("close_door_after", &self.close_door_after)
            .field("sk_opener", &"<redacted>")
            .field("drop", &self.drop)
            .field("classification", &self.classification)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitDropOptions {
    pub confirm_owner_handle: bool,
    pub confirmed_restore_handle: Option<String>,
    pub handle_override: Option<String>,
    pub client_only: bool,
}

#[derive(Debug, Clone)]
pub enum ScannedDropCommitOutcome {
    ApprovedJoin { approved: Box<PoboxApprovedDevice>, close_door_after: bool },
    ApprovedOwnerOwnDevice(Box<PoboxApprovedDevice>),
    ForwardedToOwner(ForwardedDeviceAdd),
    BackfilledDirectory { handle: String, device_name: String },
    DirectoryAlreadyUpToDate,
}

/// Cryptographic/policy proof that a drop has satisfied its SAS requirement before commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitSasProof {
    /// Constant-time verified 6-digit SAS code typed by the approver (required for `VerifyJoin`,
    /// `OwnDevice`, `AddOwnBackfill`, and `--code` approvals).
    TypedCode(String),
    /// Passwordless `AutoApprove` door mode — strictly valid ONLY for `DoorKind::JoinPen` +
    /// `DropClassification::JoinPending`.
    AutoApproveJoinOnly,
    /// Directory-only `JoinBackfill` recovery — strictly valid ONLY for
    /// `DropClassification::JoinBackfill`.
    JoinBackfillOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorDropDecision {
    /// Approves the scanned drop. For every drop kind requiring SAS (`JoinPending`,
    /// `AddOwnPending`, `AddOwnBackfill`), `typed_sas` MUST contain the user-entered 6-digit
    /// code; the core session verifies it in constant time BEFORE calling `unlock_owner` or
    /// committing anything.
    Approve {
        typed_sas: Option<String>,
        opts: CommitDropOptions,
    },
    Decline,
    Skip,
    Stop,
}

#[derive(Debug, Clone)]
pub enum DoorSessionEvent {
    Notice(DoorDropNotice),
    Committed(Box<ScannedDropCommitOutcome>),
    InvalidDropCeilingReached { invalid_drops_seen: usize },
    TransientPollError(String),
}

pub trait DoorSessionHandler {
    fn on_event(&mut self, event: DoorSessionEvent) -> anyhow::Result<()>;
    fn decide(&mut self, item: &ScannedDoorItem, is_owner_device: bool) -> anyhow::Result<DoorDropDecision>;
}

async fn sync_and_hydrate(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    client: &RegistryClient,
    sk: &Ed25519SecretKey,
    group_id: &GroupId,
    reconcile_retired: bool,
    now_unix: i64,
) -> anyhow::Result<(AuthorityState, HydratedDirectory)> {
    let (state, _) = sync_authority_state_from_registry(store, client, sk, group_id).await?;
    let mut hydrated = load_or_hydrate_directory(store, hot, &state, Some(client), sk).await?;
    if reconcile_retired {
        reconcile_retired_handles_with_state(&state, &mut hydrated.snapshot, now_unix);
    }
    Ok((state, hydrated))
}

enum ClassifiedOutcome {
    Actionable(Box<ScannedDoorItem>),
    AutoAck { invalid: bool, notice: Option<DoorDropNotice> },
    Ignore,
}

#[allow(clippy::too_many_arguments)]
fn classify_single_drop(
    store: &mut ClientStore,
    rec: &PenClientRecord,
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    door_id: [u8; POBOX_ID_LEN],
    close_door_after: bool,
    drop: VerifiedPoboxDrop,
    mode: DoorScanMode,
    own_handle: Option<&str>,
    now_unix: i64,
) -> anyhow::Result<ClassifiedOutcome> {
    let classification = if mode == DoorScanMode::AutoApprove {
        if drop.door_kind != DoorKind::JoinPen {
            return Ok(ClassifiedOutcome::AutoAck { invalid: true, notice: None });
        } else if state.active_devices().contains_key(&drop.knock.pk_device) {
            DropClassification::AlreadyActiveInDirectory
        } else if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
            DropClassification::AlreadyRevoked
        } else {
            DropClassification::JoinPending {
                normalized_handle: drop.knock.handle.clone(),
                is_owner_handle_collision: false,
                retired: RetiredHandleInspection::NotRetired,
            }
        }
    } else {
        let current_rec = store.get_pen(&rec.group_id).cloned().unwrap_or_else(|| rec.clone());
        let (is_owner, can_join, owner_norm, member_pk) = match mode {
            DoorScanMode::OwnDevice { is_owner_device, member_pk } => (
                is_owner_device,
                is_owner_device,
                is_owner_device.then_some(own_handle).flatten(),
                (!is_owner_device).then_some(member_pk),
            ),
            _ => (true, true, own_handle, None),
        };
        classify_door_drop(
            &drop, &current_rec, state, dir, is_owner, can_join, own_handle, owner_norm,
            member_pk, now_unix,
        )
    };

    match classification {
        DropClassification::Ignore => Ok(ClassifiedOutcome::Ignore),
        DropClassification::RejectAddOwnWantsHost => Ok(ClassifiedOutcome::AutoAck {
            invalid: true,
            notice: Some(DoorDropNotice::RejectAddOwnWantsHost { device_name: drop.knock.device_name }),
        }),
        DropClassification::AlreadyRevoked => Ok(ClassifiedOutcome::AutoAck {
            invalid: true,
            notice: Some(DoorDropNotice::AlreadyRevoked {
                device_name: drop.knock.device_name,
                fingerprint: drop.fingerprint,
            }),
        }),
        DropClassification::AlreadyActiveInDirectory => Ok(ClassifiedOutcome::AutoAck {
            invalid: false,
            notice: Some(DoorDropNotice::AlreadyActiveInDirectory {
                device_name: drop.knock.device_name,
                fingerprint: drop.fingerprint,
            }),
        }),
        DropClassification::RejectInvalidHandle(error) => Ok(ClassifiedOutcome::AutoAck {
            invalid: true,
            notice: Some(DoorDropNotice::RejectInvalidHandle { handle: drop.knock.handle, error }),
        }),
        classification => {
            if let DropClassification::JoinPending { ref normalized_handle, ref retired, .. } = classification
                && matches!(retired, RetiredHandleInspection::Expired | RetiredHandleInspection::Stale)
            {
                let stale_key = matches!(retired, RetiredHandleInspection::Stale).then(|| normalized_handle.clone());
                store.mutate_pen_atomic(&rec.group_id, |r| {
                    r.prune_expired_pending_restores(now_unix);
                    if let Some(ref k) = stale_key {
                        r.pending_restored_member_ids.remove(k);
                    }
                    Ok(())
                })?;
            }
            Ok(ClassifiedOutcome::Actionable(Box::new(ScannedDoorItem {
                door_id,
                close_door_after: close_door_after && mode != DoorScanMode::AutoApprove,
                drop,
                classification,
                own_handle: own_handle.map(str::to_owned),
                members_can_host: dir.members_can_host,
            })))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn classify_fetched_door_batch(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    client: &RegistryClient,
    rec: &PenClientRecord,
    sk_opener: &Ed25519SecretKey,
    door_id: &[u8; POBOX_ID_LEN],
    batch: DoorDropsBatch,
    mode: DoorScanMode,
    skipped: Option<&HashSet<[u8; 32]>>,
    now_unix: i64,
) -> anyhow::Result<ScannedDoorBatch> {
    let close_door_after = batch.max_drops == 1;
    let can_ack_invalid = match mode {
        DoorScanMode::OwnerAll => matches!(batch.door_kind, DoorKind::JoinPen | DoorKind::AddOwnDevice),
        DoorScanMode::AutoApprove | DoorScanMode::VerifyJoin => batch.door_kind == DoorKind::JoinPen,
        DoorScanMode::OwnDevice { .. } => batch.door_kind == DoorKind::AddOwnDevice,
    };
    let mut auto_ack_ids = if can_ack_invalid { batch.invalid_drop_ids } else { Vec::new() };
    let mut invalid_count = auto_ack_ids.len();

    let unskipped: Vec<VerifiedPoboxDrop> = batch
        .drops
        .into_iter()
        .filter(|d| !skipped.is_some_and(|s| s.contains(&d.drop_id)))
        .filter(|d| !matches!(mode, DoorScanMode::OwnDevice { .. }) || d.door_kind == DoorKind::AddOwnDevice)
        .collect();
    let (mut items, mut notices) = (Vec::new(), Vec::new());

    if !unskipped.is_empty() {
        let empty_dir = DirectorySnapshot::default();
        let (state, hydrated_opt) = match mode {
            DoorScanMode::OwnDevice { is_owner_device: false, .. } => {
                let (st, _) = sync_authority_state_from_registry(store, client, sk_opener, &rec.group_id).await?;
                let hyd = load_or_hydrate_directory(store, hot, &st, Some(client), sk_opener).await.ok();
                (st, hyd)
            }
            _ => {
                let (st, hyd) = sync_and_hydrate(
                    store, hot, client, sk_opener, &rec.group_id,
                    batch.door_kind == DoorKind::JoinPen, now_unix,
                ).await?;
                (st, Some(hyd))
            }
        };
        let dir_ref = hydrated_opt.as_ref().map_or(&empty_dir, |h| &h.snapshot);
        let own_handle = dir_ref
            .members
            .get(&rec.device_pubkey)
            .and_then(|m| normalize_member_handle(&m.handle).ok());

        for drop in unskipped {
            let drop_id = drop.drop_id;
            match classify_single_drop(
                store, rec, &state, dir_ref, *door_id, close_door_after, drop, mode,
                own_handle.as_deref(), now_unix,
            )? {
                ClassifiedOutcome::Actionable(item) => items.push(*item),
                ClassifiedOutcome::AutoAck { invalid, notice } => {
                    auto_ack_ids.push(drop_id);
                    invalid_count = invalid_count.saturating_add(usize::from(invalid));
                    if let Some(n) = notice {
                        notices.push(n);
                    }
                }
                ClassifiedOutcome::Ignore => {}
            }
        }
    }

    Ok(ScannedDoorBatch {
        door_id: *door_id,
        door_kind: batch.door_kind,
        close_door_after,
        items,
        auto_ack_ids,
        invalid_count,
        notices,
    })
}

/// Fetches, syncs, reconciles, and classifies one door batch, propagating fetch/sync errors.
#[allow(clippy::too_many_arguments)]
pub async fn scan_single_door_batch(
    store: &mut ClientStore, hot: &dyn HotKeychainStore, client: &RegistryClient,
    rec: &PenClientRecord, sk_opener: &Ed25519SecretKey, door_id: &[u8; POBOX_ID_LEN],
    mode: DoorScanMode, skipped: Option<&HashSet<[u8; 32]>>, now_unix: i64,
) -> anyhow::Result<ScannedDoorBatch> {
    let batch = fetch_and_verify_door_drops(hot, client, sk_opener, door_id).await?;
    classify_fetched_door_batch(store, hot, client, rec, sk_opener, door_id, batch, mode, skipped, now_unix).await
}

/// Executes one poll tick against an open door, mapping HTTP 404 to [`DoorPollTick::DoorClosed`]
/// and other fetch errors to [`DoorPollTick::TransientError`].
#[allow(clippy::too_many_arguments)]
pub async fn poll_single_door_tick(
    store: &mut ClientStore, hot: &dyn HotKeychainStore, client: &RegistryClient,
    rec: &PenClientRecord, sk_opener: &Ed25519SecretKey, door_id: &[u8; POBOX_ID_LEN],
    mode: DoorScanMode, skipped: Option<&HashSet<[u8; 32]>>, now_unix: i64,
) -> anyhow::Result<DoorPollTick> {
    let batch = match fetch_and_verify_door_drops(hot, client, sk_opener, door_id).await {
        Ok(b) => b,
        Err(err) if is_door_closed_error(&err) => return Ok(DoorPollTick::DoorClosed),
        Err(err) => return Ok(DoorPollTick::TransientError(err)),
    };
    Ok(DoorPollTick::Scanned(Box::new(
        classify_fetched_door_batch(store, hot, client, rec, sk_opener, door_id, batch, mode, skipped, now_unix).await?,
    )))
}

/// Runs the single unified headless foreground polling session for `AutoApprove`, `VerifyJoin`,
/// or `OwnDevice` doors.
#[allow(clippy::too_many_arguments)]
pub async fn run_foreground_door_session<O, FShutdown, H, FUnlock>(
    store: &mut ClientStore, hot: &dyn HotKeychainStore, owner: &O, client: &RegistryClient,
    sk_poll: &Ed25519SecretKey, opened: &OpenedPoboxDoor, mode: DoorScanMode,
    cfg: DoorPollLoopConfig, shutdown: FShutdown, handler: &mut H, mut unlock_owner: FUnlock,
) -> anyhow::Result<DoorSessionOutcome>
where
    O: OwnerKeyVaultStore,
    FShutdown: Future<Output = ()>,
    H: DoorSessionHandler,
    FUnlock: FnMut(&mut ClientStore, &O) -> anyhow::Result<Ed25519SecretKey>,
{
    match (mode, opened.door_kind) {
        (DoorScanMode::AutoApprove, k) if k != DoorKind::JoinPen => bail!("refusing auto-approve loop for non-JoinPen door"),
        (DoorScanMode::VerifyJoin, k) if k != DoorKind::JoinPen => bail!("refusing foreground verify loop for non-JoinPen door"),
        (DoorScanMode::OwnDevice { .. }, k) if k != DoorKind::AddOwnDevice => bail!("refusing foreground own-device loop for non-AddOwnDevice door"),
        _ => {}
    }

    tokio::pin!(shutdown);
    let deadline = tokio::time::Instant::now() + cfg.ttl;
    let (mut completed_count, mut door_already_closed, mut invalid_drops_seen) = (0usize, false, 0usize);
    let mut skipped_drop_ids: HashSet<[u8; 32]> = HashSet::new();
    let mut last_poll_err: Option<String> = None;
    let finish = |completed_count, door_already_closed, exit| {
        Ok(DoorSessionOutcome { completed_count, door_already_closed, exit })
    };

    loop {
        let Some(rec) = store.get_pen(&opened.group_id).cloned() else {
            return finish(completed_count, door_already_closed, DoorLoopExit::StoppedByCallback);
        };
        let is_owner_device = !matches!(mode, DoorScanMode::OwnDevice { .. })
            || is_local_pen_owner(store, owner, opened.group_id);
        let tick_mode = match mode {
            DoorScanMode::OwnDevice { .. } => DoorScanMode::OwnDevice { is_owner_device, member_pk: sk_poll.public_key() },
            other => other,
        };

        match poll_single_door_tick(
            store, hot, client, &rec, sk_poll, &opened.door_id, tick_mode,
            Some(&skipped_drop_ids), unix_now_secs(),
        ).await? {
            DoorPollTick::DoorClosed => return finish(completed_count, true, DoorLoopExit::DoorClosedRemotely),
            DoorPollTick::TransientError(err) => {
                let raw = err.to_string();
                if last_poll_err.as_deref() != Some(raw.as_str()) {
                    handler.on_event(DoorSessionEvent::TransientPollError(raw.clone()))?;
                    last_poll_err = Some(raw);
                }
            }
            DoorPollTick::Scanned(scanned) => {
                last_poll_err = None;
                let mut drops_to_ack = scanned.auto_ack_ids;
                invalid_drops_seen = invalid_drops_seen.saturating_add(scanned.invalid_count);
                for notice in scanned.notices {
                    handler.on_event(DoorSessionEvent::Notice(notice))?;
                }

                let (mut state_dirty, mut stop_exit) = (false, None);
                for mut item in scanned.items {
                    let Some(current_rec) = store.get_pen(&opened.group_id).cloned() else {
                        stop_exit = Some(DoorLoopExit::StoppedByCallback);
                        break;
                    };

                    let fresh_dir = if state_dirty || tick_mode == DoorScanMode::AutoApprove {
                        let now = unix_now_secs();
                        let (st, hyd) = sync_and_hydrate(
                            store, hot, client, sk_poll, &opened.group_id,
                            opened.door_kind == DoorKind::JoinPen, now,
                        ).await?;
                        if state_dirty {
                            let own_h = hyd.snapshot.members.get(&current_rec.device_pubkey)
                                .and_then(|m| normalize_member_handle(&m.handle).ok());
                            let drop_id = item.drop.drop_id;
                            match classify_single_drop(
                                store, &current_rec, &st, &hyd.snapshot, opened.door_id, false,
                                item.drop, tick_mode, own_h.as_deref(), now,
                            )? {
                                ClassifiedOutcome::Actionable(updated) => item = *updated,
                                ClassifiedOutcome::AutoAck { invalid, notice } => {
                                    drops_to_ack.push(drop_id);
                                    invalid_drops_seen = invalid_drops_seen.saturating_add(usize::from(invalid));
                                    if let Some(n) = notice {
                                        handler.on_event(DoorSessionEvent::Notice(n))?;
                                    }
                                    continue;
                                }
                                ClassifiedOutcome::Ignore => continue,
                            }
                            state_dirty = false;
                        }
                        Some(hyd.snapshot)
                    } else {
                        None
                    };

                    let (commit_role, sas_proof, commit_opts) = match tick_mode {
                        DoorScanMode::AutoApprove => {
                            let dir = fresh_dir.as_ref().expect("synced for AutoApprove");
                            let owner_h = dir.members.get(&current_rec.device_pubkey).map(|m| m.handle.as_str()).unwrap_or("");
                            let handle = resolve_auto_approve_handle(&item.drop.knock.handle, dir, owner_h)?;
                            (
                                CodeScanRole::Owner,
                                CommitSasProof::AutoApproveJoinOnly,
                                CommitDropOptions { handle_override: Some(handle), ..Default::default() },
                            )
                        }
                        DoorScanMode::OwnDevice { .. } => {
                            if !matches!(item.classification, DropClassification::AddOwnPending { .. }) {
                                continue;
                            }
                            match handler.decide(&item, is_owner_device)? {
                                DoorDropDecision::Approve { typed_sas, opts } => {
                                    let Some(code) = typed_sas.filter(|c| verify_typed_sas(&item.drop.sas, c)) else {
                                        stop_exit = Some(DoorLoopExit::StoppedByCallback);
                                        break;
                                    };
                                    (
                                        if is_owner_device { CodeScanRole::Owner } else { CodeScanRole::Member },
                                        CommitSasProof::TypedCode(code),
                                        opts,
                                    )
                                }
                                DoorDropDecision::Decline => {
                                    drops_to_ack.push(item.drop.drop_id);
                                    stop_exit = Some(DoorLoopExit::StoppedByCallback);
                                    break;
                                }
                                DoorDropDecision::Skip | DoorDropDecision::Stop => {
                                    stop_exit = Some(DoorLoopExit::StoppedByCallback);
                                    break;
                                }
                            }
                        }
                        DoorScanMode::VerifyJoin | DoorScanMode::OwnerAll => {
                            if let DropClassification::JoinPending { ref normalized_handle, ref retired, .. } = item.classification
                                && let Some(error) = retired.cli_block_error(normalized_handle, &current_rec.pen_slug)
                            {
                                handler.on_event(DoorSessionEvent::Notice(DoorDropNotice::RetiredHandleBlocked {
                                    handle: normalized_handle.clone(), error,
                                }))?;
                                skipped_drop_ids.insert(item.drop.drop_id);
                                continue;
                            }
                            match handler.decide(&item, true)? {
                                DoorDropDecision::Approve { typed_sas, opts } => {
                                    let proof = if matches!(item.classification, DropClassification::JoinBackfill { .. }) {
                                        CommitSasProof::JoinBackfillOnly
                                    } else {
                                        let Some(code) = typed_sas.filter(|c| verify_typed_sas(&item.drop.sas, c)) else {
                                            skipped_drop_ids.insert(item.drop.drop_id);
                                            continue;
                                        };
                                        CommitSasProof::TypedCode(code)
                                    };
                                    (CodeScanRole::Owner, proof, opts)
                                }
                                DoorDropDecision::Decline => { drops_to_ack.push(item.drop.drop_id); continue; }
                                DoorDropDecision::Skip => { skipped_drop_ids.insert(item.drop.drop_id); continue; }
                                DoorDropDecision::Stop => { stop_exit = Some(DoorLoopExit::StoppedByCallback); break; }
                            }
                        }
                    };

                    let is_backfill = matches!(
                        item.classification,
                        DropClassification::JoinBackfill { .. } | DropClassification::AddOwnBackfill { .. }
                    );
                    let matched = MatchedCodeDrop {
                        door_id: opened.door_id,
                        close_door_after: matches!(tick_mode, DoorScanMode::OwnDevice { .. }),
                        sk_opener: sk_poll.clone(),
                        drop: item.drop,
                        classification: item.classification,
                    };
                    let outcome = match commit_scanned_drop(
                        store, hot, owner, client, &current_rec, commit_role, &matched, sas_proof,
                        commit_opts, &mut unlock_owner,
                    ).await {
                        Ok(o) => o,
                        Err(_) if is_backfill => continue,
                        Err(err) => return Err(err),
                    };

                    match &outcome {
                        ScannedDropCommitOutcome::ApprovedJoin { .. } => { completed_count += 1; state_dirty = true; }
                        ScannedDropCommitOutcome::ApprovedOwnerOwnDevice(a) => { completed_count += 1; door_already_closed = a.door_closed; state_dirty = true; }
                        ScannedDropCommitOutcome::ForwardedToOwner(f) => { completed_count += 1; door_already_closed = f.door_closed; state_dirty = true; }
                        ScannedDropCommitOutcome::BackfilledDirectory { .. } => state_dirty = true,
                        ScannedDropCommitOutcome::DirectoryAlreadyUpToDate => {}
                    }
                    handler.on_event(DoorSessionEvent::Committed(Box::new(outcome)))?;
                    if completed_count >= cfg.max_approvals || matches!(tick_mode, DoorScanMode::OwnDevice { .. }) {
                        stop_exit = Some(DoorLoopExit::MaxApprovalsReached);
                        break;
                    }
                }

                if !door_already_closed && !drops_to_ack.is_empty()
                    && let Err(err) = ack_pobox_door_drops(client, sk_poll, &opened.group_id, &opened.door_id, &drops_to_ack).await
                {
                    tracing::warn!(group_id = %opened.group_id.to_hex(), %err, "failed acknowledging invalid/declined drops");
                }
                if let Some(exit) = stop_exit {
                    return finish(completed_count, door_already_closed, exit);
                }
                if invalid_drops_seen >= cfg.invalid_drop_ceiling {
                    handler.on_event(DoorSessionEvent::InvalidDropCeilingReached { invalid_drops_seen })?;
                    return finish(completed_count, door_already_closed, DoorLoopExit::InvalidDropCeilingReached { invalid_drops_seen });
                }
            }
        }

        if tokio::time::Instant::now() >= deadline {
            return finish(completed_count, door_already_closed, DoorLoopExit::TimedOut);
        }
        tokio::select! {
            biased;
            _ = shutdown.as_mut() => return finish(completed_count, door_already_closed, DoorLoopExit::Shutdown),
            _ = tokio::time::sleep_until(deadline) => return finish(completed_count, door_already_closed, DoorLoopExit::TimedOut),
            _ = tokio::time::sleep(cfg.poll_interval) => {}
        }
    }
}

/// Scans `door_ids` for one pending drop matching `target_code` in constant time, auto-acking
/// invalid/stale drops and failing closed on 0 or >1 matches.
#[allow(clippy::too_many_arguments)]
pub async fn scan_doors_for_code_match<O, FUnlock>(
    store: &mut ClientStore, hot: &dyn HotKeychainStore, owner: &O, client: &RegistryClient,
    rec: &PenClientRecord, role: CodeScanRole, door_ids: &[[u8; POBOX_ID_LEN]],
    door_id_specified: bool, target_code: &str, mut ensure_owner_unlocked: FUnlock,
) -> anyhow::Result<MatchedCodeDrop>
where
    O: OwnerKeyVaultStore,
    FUnlock: FnMut(&mut ClientStore, &O) -> anyhow::Result<()>,
{
    let mut matched = Vec::new();
    let member_sk = (role == CodeScanRole::Member)
        .then(|| load_or_init_master_seed(hot).map(|s| derive_pen_transport_key(&s, &rec.group_id)))
        .transpose()?;

    for &door_id in door_ids {
        let (sk_opener, scan_mode) = match role {
            CodeScanRole::Member => {
                let sk = member_sk.as_ref().expect("Member").clone();
                let pk = sk.public_key();
                (sk, DoorScanMode::OwnDevice { is_owner_device: false, member_pk: pk })
            }
            CodeScanRole::Owner => {
                if door_close_may_need_owner_key(hot, rec.group_id, &door_id) {
                    ensure_owner_unlocked(store, owner)?;
                }
                (resolve_door_opener_key(hot, owner, rec.group_id, &door_id)?, DoorScanMode::OwnerAll)
            }
        };

        let scanned = scan_single_door_batch(
            store, hot, client, rec, &sk_opener, &door_id, scan_mode, None, unix_now_secs(),
        ).await?;
        for item in scanned.items {
            let actionable = role == CodeScanRole::Owner
                || matches!(item.classification, DropClassification::AddOwnPending { .. });
            if actionable && verify_typed_sas(&item.drop.sas, target_code) {
                matched.push(MatchedCodeDrop {
                    door_id, close_door_after: item.close_door_after,
                    sk_opener: sk_opener.clone(), drop: item.drop, classification: item.classification,
                });
            }
        }
        if !scanned.auto_ack_ids.is_empty() {
            let _ = ack_pobox_door_drops(client, &sk_opener, &rec.group_id, &door_id, &scanned.auto_ack_ids).await;
        }
    }

    let (singular, plural) = match role {
        CodeScanRole::Member => ("own-device request", "own-device requests"),
        CodeScanRole::Owner => ("request", "requests"),
    };
    if matched.is_empty() {
        bail!("no pending {singular} matched the provided verification code");
    }
    if matched.len() > 1 {
        if !door_id_specified {
            bail!("ambiguous verification code matched {} pending {plural}; pass --door-id <32-hex> to disambiguate", matched.len());
        }
        bail!("ambiguous verification code matched {} pending {plural} on the specified door", matched.len());
    }
    Ok(matched.remove(0))
}

/// Commits any scanned actionable drop after verifying `sas_proof` in constant time, with lazy
/// owner unlock (never calling `unlock_owner` until SAS passes and dropping `sk_owner` immediately).
#[allow(clippy::too_many_arguments)]
pub async fn commit_scanned_drop<O, FUnlock>(
    store: &mut ClientStore, hot: &dyn HotKeychainStore, owner: &O, client: &RegistryClient,
    rec: &PenClientRecord, role: CodeScanRole, matched: &MatchedCodeDrop,
    sas_proof: CommitSasProof, opts: CommitDropOptions, mut unlock_owner: FUnlock,
) -> anyhow::Result<ScannedDropCommitOutcome>
where
    O: OwnerKeyVaultStore,
    FUnlock: FnMut(&mut ClientStore, &O) -> anyhow::Result<Ed25519SecretKey>,
{
    match (&matched.classification, &sas_proof) {
        (DropClassification::JoinBackfill { .. }, CommitSasProof::JoinBackfillOnly) => {}
        (DropClassification::JoinPending { .. }, CommitSasProof::AutoApproveJoinOnly)
            if matched.drop.door_kind == DoorKind::JoinPen => {}
        (
            DropClassification::JoinPending { .. }
            | DropClassification::AddOwnPending { .. }
            | DropClassification::AddOwnBackfill { .. },
            CommitSasProof::TypedCode(code),
        ) => {
            if !verify_typed_sas(&matched.drop.sas, code) {
                bail!("verification code mismatch");
            }
        }
        _ => bail!("verification code mismatch or unsupported SAS proof for drop classification"),
    }

    if role == CodeScanRole::Member && matches!(matched.classification, DropClassification::AddOwnPending { .. }) {
        let out = forward_device_add_to_owner(store, hot, client, &matched.sk_opener, &matched.drop, true).await?;
        return Ok(ScannedDropCommitOutcome::ForwardedToOwner(out));
    }
    if role != CodeScanRole::Owner {
        bail!("unsupported drop classification for commit");
    }

    let sk_owner = unlock_owner(store, owner)?;
    let res = async {
        match &matched.classification {
            DropClassification::AddOwnPending { .. } => Ok(ScannedDropCommitOutcome::ApprovedOwnerOwnDevice(Box::new(
                approve_pobox_owner_own_device_drop(
                    store, hot, owner, client, &sk_owner, &matched.sk_opener, &matched.drop, true, opts.client_only,
                ).await?,
            ))),
            DropClassification::JoinPending { .. } => Ok(ScannedDropCommitOutcome::ApprovedJoin {
                approved: Box::new(approve_pobox_join_drop(
                    store, hot, owner, client, &sk_owner, &matched.drop, true, opts.client_only,
                    opts.handle_override.as_deref(), opts.confirm_owner_handle,
                    opts.confirmed_restore_handle.as_deref(), matched.close_door_after,
                ).await?),
                close_door_after: matched.close_door_after,
            }),
            DropClassification::AddOwnBackfill { .. } | DropClassification::JoinBackfill { .. } => {
                let is_join = matches!(matched.classification, DropClassification::JoinBackfill { .. });
                let (state, mut hydrated) = sync_and_hydrate(
                    store, hot, client, &sk_owner, &rec.group_id, is_join, unix_now_secs(),
                ).await?;
                let backfilled = match &matched.classification {
                    DropClassification::AddOwnBackfill { .. } => backfill_owner_own_device_directory_if_missing(
                        store, hot, owner, client, &sk_owner, &state, &mut hydrated,
                        &rec.device_pubkey, &matched.drop.knock.pk_device,
                        matched.drop.knock.device_name.clone(), true,
                    ).await?.map(|(h, _)| h),
                    DropClassification::JoinBackfill { normalized_handle, .. } => backfill_join_drop_directory_if_missing(
                        store, hot, owner, client, &sk_owner, &state, &mut hydrated,
                        &rec.device_pubkey, &matched.drop.knock.pk_device,
                        normalized_handle.clone(), matched.drop.knock.device_name.clone(),
                        opts.confirm_owner_handle, opts.confirmed_restore_handle.as_deref(),
                    ).await?.map(|_| normalized_handle.clone()),
                    _ => unreachable!(),
                };
                match backfilled {
                    Some(handle) => {
                        let _ = ack_pobox_door_drops(client, &matched.sk_opener, &rec.group_id, &matched.door_id, &[matched.drop.drop_id]).await;
                        Ok(ScannedDropCommitOutcome::BackfilledDirectory { handle, device_name: matched.drop.knock.device_name.clone() })
                    }
                    None => Ok(ScannedDropCommitOutcome::DirectoryAlreadyUpToDate),
                }
            }
            _ => bail!("unsupported drop classification for commit"),
        }
    }.await;
    drop(sk_owner);
    res
}
