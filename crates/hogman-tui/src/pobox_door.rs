//! Live Unified PO Box door controller and approval helpers for `hogman vt100`.
//!
//! Security invariants:
//! - Delegates strictly to [`crate::ops::pobox_door`] with zero duplicated crypto or policy logic.
//! - Supports both owners (`DoorKind::JoinPen`, `max_drops` pending buffer in `1..=100`) and
//!   non-owners (`DoorKind::AddOwnDevice`, single-use `max_drops` locked to `1`).
//! - NEVER logs `hgd1.` door keys via `tracing::*`.
//! - Exposes all 4 PO Box request types (`JoinDrop`, `JoinBackfill`, `AddOwnDrop`,
//!   `OwnerDeviceAdd`) and only runs recovery writes when `auto_handle_recovery == true`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::pobox::{DoorKind, POBOX_ID_LEN};
use hogman_dag::{
    GroupId, derive_pen_transport_key, normalize_member_handle, normalize_member_handle_for_write,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use zeroize::Zeroizing;

pub(crate) use crate::ops::pobox_door::parse_door_id_hex;
use crate::ops::pobox_door::{
    ForwardedDeviceAdd, OwnerRequestAction, PendingRestoreStatus, PoboxApprovedDevice,
    VerifiedOwnerDeviceAdd, VerifiedPoboxDrop, ack_pobox_door_drops, approve_pobox_join_drop,
    approve_pobox_owner_own_device_drop, backfill_join_drop_directory_if_missing,
    backfill_owner_own_device_directory_if_missing, close_pobox_door, fetch_and_verify_door_drops,
    forward_device_add_to_owner, inspect_pending_restore_for_handle, list_pobox_owner_requests,
    open_pobox_door, process_pobox_owner_request, reconstruct_persisted_door,
    resolve_door_opener_key, sweep_expired_doors, validate_max_drops, verify_typed_sas,
};
use crate::ops::{
    load_or_hydrate_directory, load_or_init_master_seed, load_owner_secret_key_opt,
    reconcile_retired_handles_with_state, resolve_pen, sync_authority_state_from_registry,
    unix_now_secs,
};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::client_state::{
    ClientStore, OwnerKeyVaultStore, OwnerUnlockCache, delete_door_secret, list_door_index,
    load_door_secret, open_hot_keychain, open_owner_vault_with_cache,
};

use super::app::{
    AttachDoorOutcome, DoorController, DoorEvent, DoorFuture, DoorKnockDecision,
    DoorKnockResolution,
};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{
    ActiveDoorView, LogLevel, PenPendingApprovals, PendingDoorKnockView, PendingRequestItem,
};

/// Polling cadence while a PO Box door is open inside `hogman vt100`.
const DOOR_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Bounded event queue capacity between the PO Box door poller task and `PoboxDoorController`.
const DOOR_EVENT_CHANNEL_CAPACITY: usize = 64;

pub(crate) fn format_remaining_ttl(expires_at_unix: i64, now_unix: i64) -> String {
    let rem = expires_at_unix.saturating_sub(now_unix);
    if rem <= 0 {
        return "expired".to_owned();
    }
    if rem >= 86_400 {
        let days = (rem + 43_199) / 86_400;
        format!("{days}d left")
    } else if rem >= 3_600 {
        let hours = (rem + 1_799) / 3_600;
        format!("{hours}h left")
    } else if rem >= 60 {
        let mins = (rem + 29) / 60;
        format!("{mins}m left")
    } else {
        format!("{rem}s left")
    }
}

pub(crate) fn door_kind_label(kind: DoorKind) -> &'static str {
    match kind {
        DoorKind::JoinPen => "JoinPen",
        DoorKind::AddOwnDevice => "AddOwnDevice",
    }
}

fn is_door_closed_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<RegistryClientError>()
            .is_some_and(|rc_err| rc_err.http_status() == Some(404))
    })
}

#[derive(Debug)]
struct ActivePoboxSession {
    door_id: [u8; POBOX_ID_LEN],
    door_id_hex: String,
    group_id: GroupId,
    pen_slug: String,
    door_kind: DoorKind,
    max_drops: u8,
    poll_task: JoinHandle<()>,
    event_rx: mpsc::Receiver<DoorEvent>,
    pending_drops: Arc<Mutex<HashMap<String, VerifiedPoboxDrop>>>,
    dismissed_knocks: Arc<Mutex<HashSet<String>>>,
    poll_resolve_lock: Arc<tokio::sync::Mutex<()>>,
    closed: Arc<AtomicBool>,
}

fn is_owner_vault_locked_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| matches!(cause.downcast_ref::<crate::CliError>(), Some(crate::CliError::OwnerVaultLocked { .. })))
}

/// Live Unified PO Box [`DoorController`] backing `o`, `c`, and live knock arrival in
/// `hogman vt100`.
#[derive(Debug)]
pub struct PoboxDoorController {
    state_dir: PathBuf,
    allow_insecure_http: bool,
    poll_interval: Duration,
    owner_unlock_cache: Arc<OwnerUnlockCache>,
    active: Option<ActivePoboxSession>,
    pending_events: VecDeque<DoorEvent>,
}

impl PoboxDoorController {
    /// Creates a new [`PoboxDoorController`] bound to `state_dir`.
    pub fn new(state_dir: PathBuf, allow_insecure_http: bool) -> Self {
        Self::with_unlock_cache(
            state_dir,
            allow_insecure_http,
            Arc::new(OwnerUnlockCache::new()),
        )
    }

    /// Creates a new [`PoboxDoorController`] sharing `owner_unlock_cache` with the `vt100`
    /// session (`Crypto P0-4` — never clones `sk_owner` into background poller tasks).
    pub fn with_unlock_cache(
        state_dir: PathBuf,
        allow_insecure_http: bool,
        owner_unlock_cache: Arc<OwnerUnlockCache>,
    ) -> Self {
        Self {
            state_dir,
            allow_insecure_http,
            poll_interval: DOOR_POLL_INTERVAL,
            owner_unlock_cache,
            active: None,
            pending_events: VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    fn stop_active_poller(&mut self) -> Option<ActivePoboxSession> {
        let sess = self.active.take()?;
        sess.closed.store(true, Ordering::Release);
        sess.poll_task.abort();
        Some(sess)
    }
}

impl Drop for PoboxDoorController {
    fn drop(&mut self) {
        if let Some(sess) = self.active.take() {
            sess.closed.store(true, Ordering::Release);
            sess.poll_task.abort();
        }
    }
}

impl DoorController for PoboxDoorController {
    fn open<'a>(
        &'a mut self,
        pen_slug: &'a str,
        ttl_secs: i64,
        max_drops: u8,
        own_device: bool,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        let pen = pen_slug.to_owned();
        Box::pin(async move {
            let mut store = ClientStore::open(self.state_dir.clone())?;
            let hot = open_hot_keychain(&self.state_dir)?;
            let owner = open_owner_vault_with_cache(
                &self.state_dir,
                Arc::clone(&self.owner_unlock_cache),
            )?;
            let _ = sweep_expired_doors(&store, &hot)?;

            // Fail closed on out-of-range `max_drops` (`0` or `> POBOX_MAX_DROPS_LIMIT`) and
            // on `own_device == true` (`AddOwnDevice`) doors with `max_drops != 1` (no silent
            // clamping). Bare `own_device == false` is strictly owner-only and fails closed in
            // `open_pobox_door` after Layer-0 sync. Never unlocks `HGO1` when `own_device == true`.
            let validated_max_drops = validate_max_drops(max_drops)?;
            if own_device && validated_max_drops != 1 {
                bail!("AddOwnDevice doors only support max_drops = 1 (got {validated_max_drops})");
            }

            let opened = open_pobox_door(
                &mut store,
                &hot,
                &owner,
                &pen,
                ttl_secs,
                Some(validated_max_drops),
                own_device,
                self.allow_insecure_http,
            )
            .await?;

            if let Some(prev) = self.stop_active_poller() {
                let prev_slug = sanitize_single_line(&prev.pen_slug);
                self.pending_events.push_back(DoorEvent::Log(
                    LogLevel::Info,
                    format!(
                        "Stopped live polling for pen '{prev_slug}' (its door {} stays open on the registry until expiry; switch to '{prev_slug}' and press c or run `hogman close --pen {prev_slug}` to close it).",
                        prev.door_id_hex,
                    ),
                ));
            }

            let door_id_hex = hex::encode(opened.door_id);
            let now_unix = unix_now_secs();
            let view = ActiveDoorView {
                window_id_hex: door_id_hex.clone(),
                pen_slug: opened.pen_slug.clone(),
                door_code: (*opened.door_key).clone(),
                door_kind: opened.door_kind,
                role_label: door_kind_label(opened.door_kind).to_owned(),
                expires_label: format_remaining_ttl(opened.expires_at_unix, now_unix),
                knocks_count: 0,
                max_knocks: u64::from(opened.max_drops),
                pending_knocks: Vec::new(),
            };

            let (event_tx, event_rx) = mpsc::channel(DOOR_EVENT_CHANNEL_CAPACITY);
            let pending_drops = Arc::new(Mutex::new(HashMap::new()));
            let dismissed_knocks = Arc::new(Mutex::new(HashSet::new()));
            let poll_resolve_lock = Arc::new(tokio::sync::Mutex::new(()));
            let closed = Arc::new(AtomicBool::new(false));

            let poll_task = spawn_door_poller(DoorPollerArgs {
                state_dir: self.state_dir.clone(),
                allow_insecure_http: self.allow_insecure_http,
                poll_interval: self.poll_interval,
                owner_unlock_cache: Arc::clone(&self.owner_unlock_cache),
                group_id: opened.group_id,
                pen_slug: opened.pen_slug.clone(),
                door_id: opened.door_id,
                door_id_hex: door_id_hex.clone(),
                door_key_display: Zeroizing::new((*opened.door_key).clone()),
                door_kind: opened.door_kind,
                expires_at_unix: opened.expires_at_unix,
                max_drops: opened.max_drops,
                event_tx,
                pending_drops: Arc::clone(&pending_drops),
                dismissed_knocks: Arc::clone(&dismissed_knocks),
                poll_resolve_lock: Arc::clone(&poll_resolve_lock),
                closed: Arc::clone(&closed),
            });

            self.active = Some(ActivePoboxSession {
                door_id: opened.door_id,
                door_id_hex,
                group_id: opened.group_id,
                pen_slug: opened.pen_slug,
                door_kind: opened.door_kind,
                max_drops: opened.max_drops,
                poll_task,
                event_rx,
                pending_drops,
                dismissed_knocks,
                poll_resolve_lock,
                closed,
            });

            Ok(view)
        })
    }

    fn attach<'a>(
        &'a mut self,
        pen_slug: &'a str,
        door_id_hex: &'a str,
    ) -> DoorFuture<'a, anyhow::Result<AttachDoorOutcome>> {
        let pen = pen_slug.to_owned();
        let raw_door_id = door_id_hex.to_owned();
        Box::pin(async move {
            let store = ClientStore::open(self.state_dir.clone())?;
            let hot = open_hot_keychain(&self.state_dir)?;
            let _ = sweep_expired_doors(&store, &hot)?;
            let rec = resolve_pen(&store, &pen)?.clone();
            let door_id = parse_door_id_hex(&raw_door_id)?;

            let Some(reconstructed) =
                reconstruct_persisted_door(&store, &hot, rec.group_id, &door_id)?
            else {
                return Ok(AttachDoorOutcome::MissingLocalSecret);
            };

            let now_unix = unix_now_secs();
            if reconstructed.expires_at_unix <= now_unix {
                let _ = delete_door_secret(&store, &hot, &door_id);
                if self.active.as_ref().is_some_and(|s| s.door_id == door_id) {
                    let _ = self.stop_active_poller();
                }
                return Ok(AttachDoorOutcome::RemoteClosedOrExpired);
            }

            let client = RegistryClient::for_state_dir(
                &self.state_dir,
                rec.registry_url.clone(),
                self.allow_insecure_http,
            )?;
            match client.pobox_get_door_payload(&door_id).await {
                Ok(None) => {
                    let _ = delete_door_secret(&store, &hot, &door_id);
                    if self.active.as_ref().is_some_and(|s| s.door_id == door_id) {
                        let _ = self.stop_active_poller();
                    }
                    return Ok(AttachDoorOutcome::RemoteClosedOrExpired);
                }
                Ok(Some(_)) => {}
                Err(err) => {
                    let door_short: String = hex::encode(door_id).chars().take(8).collect();
                    let clean = sanitize_single_line(
                        &crate::registry_client::redact_invite_tokens(&format!("{err:#}")),
                    );
                    self.pending_events.push_back(DoorEvent::Log(
                        LogLevel::Warn,
                        format!(
                            "Could not verify door {door_short} on registry ({clean}); attached locally and live poller will retry.",
                        ),
                    ));
                }
            }

            if let Some(prev) = self.stop_active_poller()
                && prev.door_id != door_id
            {
                let prev_slug = sanitize_single_line(&prev.pen_slug);
                self.pending_events.push_back(DoorEvent::Log(
                    LogLevel::Info,
                    format!(
                        "Stopped live polling for pen '{prev_slug}' (its door {} stays open on the registry until expiry; switch to '{prev_slug}' and press c or run `hogman close --pen {prev_slug}` to close it).",
                        prev.door_id_hex,
                    ),
                ));
            }

            let door_id_hex = hex::encode(reconstructed.door_id);
            let now_unix = unix_now_secs();
            let view = ActiveDoorView {
                window_id_hex: door_id_hex.clone(),
                pen_slug: reconstructed.pen_slug.clone(),
                door_code: (*reconstructed.door_key).clone(),
                door_kind: reconstructed.door_kind,
                role_label: door_kind_label(reconstructed.door_kind).to_owned(),
                expires_label: format_remaining_ttl(reconstructed.expires_at_unix, now_unix),
                knocks_count: 0,
                max_knocks: u64::from(reconstructed.max_drops),
                pending_knocks: Vec::new(),
            };

            let (event_tx, event_rx) = mpsc::channel(DOOR_EVENT_CHANNEL_CAPACITY);
            let pending_drops = Arc::new(Mutex::new(HashMap::new()));
            let dismissed_knocks = Arc::new(Mutex::new(HashSet::new()));
            let poll_resolve_lock = Arc::new(tokio::sync::Mutex::new(()));
            let closed = Arc::new(AtomicBool::new(false));

            let poll_task = spawn_door_poller(DoorPollerArgs {
                state_dir: self.state_dir.clone(),
                allow_insecure_http: self.allow_insecure_http,
                poll_interval: self.poll_interval,
                owner_unlock_cache: Arc::clone(&self.owner_unlock_cache),
                group_id: reconstructed.group_id,
                pen_slug: reconstructed.pen_slug.clone(),
                door_id: reconstructed.door_id,
                door_id_hex: door_id_hex.clone(),
                door_key_display: Zeroizing::new((*reconstructed.door_key).clone()),
                door_kind: reconstructed.door_kind,
                expires_at_unix: reconstructed.expires_at_unix,
                max_drops: reconstructed.max_drops,
                event_tx,
                pending_drops: Arc::clone(&pending_drops),
                dismissed_knocks: Arc::clone(&dismissed_knocks),
                poll_resolve_lock: Arc::clone(&poll_resolve_lock),
                closed: Arc::clone(&closed),
            });

            self.active = Some(ActivePoboxSession {
                door_id: reconstructed.door_id,
                door_id_hex,
                group_id: reconstructed.group_id,
                pen_slug: reconstructed.pen_slug,
                door_kind: reconstructed.door_kind,
                max_drops: reconstructed.max_drops,
                poll_task,
                event_rx,
                pending_drops,
                dismissed_knocks,
                poll_resolve_lock,
                closed,
            });

            Ok(AttachDoorOutcome::Attached(view))
        })
    }

    fn close<'a>(
        &'a mut self,
        pen_slug: Option<&'a str>,
        explicit_door_id: Option<&'a str>,
    ) -> DoorFuture<'a, anyhow::Result<String>> {
        let pen_owned = pen_slug.map(str::to_owned);
        let explicit_owned = explicit_door_id.map(str::to_owned);
        Box::pin(async move {
            let mut store = ClientStore::open(self.state_dir.clone())?;
            let hot = open_hot_keychain(&self.state_dir)?;
            let owner = open_owner_vault_with_cache(
                &self.state_dir,
                Arc::clone(&self.owner_unlock_cache),
            )?;
            let _ = sweep_expired_doors(&store, &hot)?;

            let (target_group_id, target_pen_slug, target_door_ids): (
                GroupId,
                String,
                Vec<[u8; POBOX_ID_LEN]>,
            ) = if let Some(raw_id) = explicit_owned {
                let door_id = parse_door_id_hex(&raw_id)?;
                let door_hex = hex::encode(door_id);
                if let Some(sess) = self.active.as_ref().filter(|s| s.door_id == door_id) {
                    (sess.group_id, sess.pen_slug.clone(), vec![sess.door_id])
                } else if let Some(entry) = list_door_index(&store)?
                    .into_iter()
                    .find(|e| e.door_id_hex.eq_ignore_ascii_case(&door_hex))
                {
                    let gid = GroupId::from_hex(&entry.group_id_hex)?;
                    let slug = store
                        .get_pen(&gid)
                        .map(|r| r.pen_slug.clone())
                        .or(pen_owned)
                        .unwrap_or(entry.group_id_hex);
                    (gid, slug, vec![door_id])
                } else if let Some(slug) = pen_owned {
                    let rec = resolve_pen(&store, &slug)?.clone();
                    (rec.group_id, rec.pen_slug, vec![door_id])
                } else {
                    bail!("no active pen selected to close door {door_hex}");
                }
            } else if let Some(sess) = self.active.as_ref().filter(|s| {
                pen_owned.is_none() || pen_owned.as_deref() == Some(s.pen_slug.as_str())
            }) {
                (sess.group_id, sess.pen_slug.clone(), vec![sess.door_id])
            } else if let Some(slug) = pen_owned {
                let rec = resolve_pen(&store, &slug)?.clone();
                let open_doors: Vec<[u8; POBOX_ID_LEN]> = list_door_index(&store)?
                    .into_iter()
                    .filter(|e| e.group_id_hex == rec.group_id.to_hex())
                    .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
                    .collect();
                if open_doors.is_empty() {
                    return Ok(format!(
                        "No open PO Box door for pen '{}'.",
                        sanitize_single_line(&rec.pen_slug)
                    ));
                }
                (rec.group_id, rec.pen_slug, open_doors)
            } else {
                return Ok("No open PO Box door.".to_owned());
            };

            let rec = store.get_pen(&target_group_id).cloned().ok_or_else(|| {
                anyhow::anyhow!("pen '{target_pen_slug}' not found in local store")
            })?;
            let client = RegistryClient::for_state_dir(
                &self.state_dir,
                rec.registry_url.clone(),
                self.allow_insecure_http,
            )?;
            let mut any_closed = false;
            for target_door_id in &target_door_ids {
                let active_lock = self
                    .active
                    .as_ref()
                    .filter(|s| s.door_id == *target_door_id)
                    .map(|s| Arc::clone(&s.poll_resolve_lock));
                let _close_guard = match active_lock {
                    Some(ref lock) => Some(lock.lock().await),
                    None => None,
                };
                if self
                    .active
                    .as_ref()
                    .is_some_and(|s| s.door_id == *target_door_id)
                {
                    let _ = self.stop_active_poller();
                }
                let sk_opener = resolve_door_opener_key(&hot, &owner, rec.group_id, target_door_id)?;
                let closed = close_pobox_door(
                    &mut store,
                    &hot,
                    &client,
                    &sk_opener,
                    &rec.group_id,
                    target_door_id,
                )
                .await?;
                any_closed |= closed;
            }

            if any_closed {
                Ok(format!(
                    "Closed door for pen '{}'.",
                    sanitize_single_line(&rec.pen_slug)
                ))
            } else {
                Ok(format!(
                    "Door for pen '{}' was already closed or expired; local secret wiped.",
                    sanitize_single_line(&rec.pen_slug)
                ))
            }
        })
    }

    fn resolve_knock<'a>(
        &'a mut self,
        decision: DoorKnockDecision,
    ) -> DoorFuture<'a, anyhow::Result<DoorKnockResolution>> {
        Box::pin(async move {
            match decision {
                DoorKnockDecision::Decline {
                    door_id_hex,
                    knock_id,
                } => {
                    let (drop_id, group_id, door_id, pen_slug, poll_resolve_lock) = {
                        let Some(ref sess) = self.active else {
                            bail!("no active PO Box door is open");
                        };
                        if sess.door_id_hex != door_id_hex {
                            bail!(
                                "active PO Box door {} does not match target door {door_id_hex}",
                                sess.door_id_hex
                            );
                        }
                        let drop = sess
                            .pending_drops
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&knock_id)
                            .cloned()
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "pending door drop {knock_id} is no longer available; press r to refresh"
                                )
                            })?;
                        (
                            drop.drop_id,
                            sess.group_id,
                            sess.door_id,
                            sess.pen_slug.clone(),
                            Arc::clone(&sess.poll_resolve_lock),
                        )
                    };
                    let _resolve_guard = poll_resolve_lock.lock().await;
                    let store = ClientStore::open(self.state_dir.clone())?;
                    let hot = open_hot_keychain(&self.state_dir)?;
                    let owner = open_owner_vault_with_cache(
                        &self.state_dir,
                        Arc::clone(&self.owner_unlock_cache),
                    )?;
                    let rec = store
                        .get_pen(&group_id)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("pen '{pen_slug}' not found"))?;
                    let client = RegistryClient::for_state_dir(
                        &self.state_dir,
                        rec.registry_url.clone(),
                        self.allow_insecure_http,
                    )?;
                    let sk_opener = resolve_door_opener_key(&hot, &owner, group_id, &door_id)?;
                    ack_pobox_door_drops(&client, &sk_opener, &group_id, &door_id, &[drop_id])
                        .await?;
                    if let Some(ref sess) = self.active
                        && sess.door_id_hex == door_id_hex
                    {
                        sess.dismissed_knocks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(knock_id.clone());
                        sess.pending_drops
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&knock_id);
                    }
                    Ok(DoorKnockResolution::Declined)
                }
                DoorKnockDecision::Approve {
                    door_id_hex,
                    knock_id,
                    client_only,
                    confirm_owner_handle,
                    confirm_restore_handle,
                } => {
                    let (drop, group_id, door_kind, max_drops, pen_slug, poll_resolve_lock) = {
                        let Some(ref sess) = self.active else {
                            bail!("no active PO Box door is open");
                        };
                        if sess.door_id_hex != door_id_hex {
                            bail!(
                                "active PO Box door {} does not match target door {door_id_hex}",
                                sess.door_id_hex
                            );
                        }
                        let drop = sess
                            .pending_drops
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&knock_id)
                            .cloned()
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "pending door drop {knock_id} is no longer available; press r to refresh"
                                )
                            })?;
                        (
                            drop,
                            sess.group_id,
                            sess.door_kind,
                            sess.max_drops,
                            sess.pen_slug.clone(),
                            Arc::clone(&sess.poll_resolve_lock),
                        )
                    };
                    let _resolve_guard = poll_resolve_lock.lock().await;

                    let mut store = ClientStore::open(self.state_dir.clone())?;
                    let hot = open_hot_keychain(&self.state_dir)?;
                    let owner = open_owner_vault_with_cache(
                        &self.state_dir,
                        Arc::clone(&self.owner_unlock_cache),
                    )?;
                    let rec = store
                        .get_pen(&group_id)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("pen '{pen_slug}' not found"))?;
                    let client = RegistryClient::for_state_dir(
                        &self.state_dir,
                        rec.registry_url.clone(),
                        self.allow_insecure_http,
                    )?;

                    match door_kind {
                        DoorKind::JoinPen => {
                            let sk_owner = load_owner_secret_key_opt(&owner, group_id)?
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "owner signing key not found for pen '{pen_slug}'"
                                    )
                                })?;
                            let close_door_after = max_drops == 1;
                            let approved = approve_pobox_join_drop(
                                &mut store,
                                &hot,
                                &owner,
                                &client,
                                &sk_owner,
                                &drop,
                                true,
                                client_only,
                                None,
                                confirm_owner_handle,
                                confirm_restore_handle.as_deref(),
                                close_door_after,
                                false,
                            )
                            .await?;

                            if let Some(ref sess) = self.active {
                                sess.dismissed_knocks
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(knock_id.clone());
                                sess.pending_drops
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&knock_id);
                            }

                            if approved.door_closed {
                                let _ = self.stop_active_poller();
                            }

                            Ok(DoorKnockResolution::ApprovedJoin {
                                pen_slug: approved.pen_slug,
                                handle: approved.handle,
                                device_name: approved.device_name,
                                is_host: approved.is_host,
                                entry_seq: approved.entry_seq,
                                door_closed: approved.door_closed,
                            })
                        }
                        DoorKind::AddOwnDevice => {
                            let master_seed = load_or_init_master_seed(&hot)?;
                            let sk_member = derive_pen_transport_key(&master_seed, &group_id);
                            let local_pk_owner = store
                                .load_pen_authority_log_readonly(&group_id)
                                .ok()
                                .flatten()
                                .map_or(rec.pk_owner, |st| st.pk_owner());
                            let owner_info = owner.inspect_owner_state(group_id)?;
                            if owner_info.active_pk_owner == Some(local_pk_owner)
                                && drop.door.opener_pubkey == rec.device_pubkey
                            {
                                let sk_owner = load_owner_secret_key_opt(&owner, group_id)?
                                    .ok_or_else(|| {
                                        anyhow::anyhow!(
                                            "owner signing key not found for pen '{pen_slug}'"
                                        )
                                    })?;
                                let approved = approve_pobox_owner_own_device_drop(
                                    &mut store,
                                    &hot,
                                    &owner,
                                    &client,
                                    &sk_owner,
                                    &sk_member,
                                    &drop,
                                    true,
                                    client_only,
                                    false,
                                )
                                .await?;
                                if let Some(ref sess) = self.active {
                                    sess.dismissed_knocks
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .insert(knock_id.clone());
                                    sess.pending_drops
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&knock_id);
                                }
                                if approved.door_closed {
                                    let _ = self.stop_active_poller();
                                }
                                Ok(DoorKnockResolution::ApprovedOwnerOwnDevice {
                                    pen_slug: approved.pen_slug,
                                    handle: approved.handle,
                                    device_name: approved.device_name,
                                    entry_seq: approved.entry_seq,
                                    door_closed: approved.door_closed,
                                })
                            } else {
                                let forwarded = forward_device_add_to_owner(
                                    &mut store, &hot, &client, &sk_member, &drop, true,
                                )
                                .await?;
                                if let Some(ref sess) = self.active {
                                    sess.dismissed_knocks
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .insert(knock_id.clone());
                                    sess.pending_drops
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&knock_id);
                                }
                                if forwarded.door_closed {
                                    let _ = self.stop_active_poller();
                                }
                                Ok(DoorKnockResolution::ForwardedDeviceAdd {
                                    pen_slug,
                                    device_name: forwarded.device_name,
                                    door_closed: forwarded.door_closed,
                                })
                            }
                        }
                    }
                }
            }
        })
    }

    fn poll_event(&mut self) -> Option<DoorEvent> {
        let mut saw_closed = false;
        if let Some(ref mut sess) = self.active {
            while let Ok(ev) = sess.event_rx.try_recv() {
                if matches!(ev, DoorEvent::Closed(_)) {
                    saw_closed = true;
                }
                self.pending_events.push_back(ev);
            }
        }
        if saw_closed {
            let _ = self.stop_active_poller();
        }
        self.pending_events.pop_front()
    }

    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, Option<anyhow::Result<String>>> {
        Box::pin(async move {
            let sess = self.stop_active_poller()?;
            let slug = sanitize_single_line(&sess.pen_slug);
            Some(Ok(format!(
                "PO Box door for '{slug}' remains open until expiry (close with `hogman close --pen {slug}` or review requests with `hogman approve --pen {slug}`).",
            )))
        })
    }
}

struct DoorPollerArgs {
    state_dir: PathBuf,
    allow_insecure_http: bool,
    poll_interval: Duration,
    owner_unlock_cache: Arc<OwnerUnlockCache>,
    group_id: GroupId,
    pen_slug: String,
    door_id: [u8; POBOX_ID_LEN],
    door_id_hex: String,
    door_key_display: Zeroizing<String>,
    door_kind: DoorKind,
    expires_at_unix: i64,
    max_drops: u8,
    event_tx: mpsc::Sender<DoorEvent>,
    pending_drops: Arc<Mutex<HashMap<String, VerifiedPoboxDrop>>>,
    dismissed_knocks: Arc<Mutex<HashSet<String>>>,
    poll_resolve_lock: Arc<tokio::sync::Mutex<()>>,
    closed: Arc<AtomicBool>,
}

fn spawn_door_poller(args: DoorPollerArgs) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(args.poll_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;

        let mut last_view: Option<ActiveDoorView> = None;
        let mut last_error: Option<String> = None;
        let mut paused_vault_locked = false;

        loop {
            ticker.tick().await;
            if args.closed.load(Ordering::Acquire) {
                break;
            }
            let now_unix = unix_now_secs();
            if now_unix >= args.expires_at_unix {
                let _ = args
                    .event_tx
                    .send(DoorEvent::Closed("PO Box door expired.".to_owned()))
                    .await;
                break;
            }

            // I-152: serialize poller ticks against resolve_knock/close so a single-use
            // close_door is strictly terminal and no in-flight or racing poller tick can emit
            // a trailing ack_door_drops after close_door.
            let Ok(_poll_guard) = args.poll_resolve_lock.try_lock() else {
                continue;
            };
            if args.closed.load(Ordering::Acquire) {
                break;
            }

            let poll_res = poll_door_once(&args, now_unix).await;
            match poll_res {
                Ok(Some(view)) => {
                    last_error = None;
                    if paused_vault_locked {
                        paused_vault_locked = false;
                        let _ = args
                            .event_tx
                            .try_send(DoorEvent::VaultLocked { paused: false });
                    }
                    if last_view.as_ref() != Some(&view) {
                        last_view = Some(view.clone());
                        if args.event_tx.send(DoorEvent::Updated(view)).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => {
                    let _ = args
                        .event_tx
                        .send(DoorEvent::Closed(
                            "PO Box door closed or expired remotely.".to_owned(),
                        ))
                        .await;
                    break;
                }
                Err(err) if is_owner_vault_locked_error(&err) => {
                    // Vault locked (via `L` or idle/sleep timeout): pause polling cleanly without
                    // closing the remote door or spamming error logs; resumes once unlocked (`U`).
                    if !paused_vault_locked {
                        paused_vault_locked = true;
                        let _ = args
                            .event_tx
                            .try_send(DoorEvent::VaultLocked { paused: true });
                    }
                }
                Err(err) => {
                    let msg = format_safe_error("Door poll failed (retrying)", err);
                    if last_error.as_deref() != Some(msg.as_str()) {
                        last_error = Some(msg.clone());
                        let _ = args.event_tx.try_send(DoorEvent::Log(LogLevel::Warn, msg));
                    }
                }
            }
        }
    })
}

async fn poll_door_once(
    args: &DoorPollerArgs,
    now_unix: i64,
) -> anyhow::Result<Option<ActiveDoorView>> {
    let mut store = ClientStore::open(args.state_dir.clone())?;
    let hot = open_hot_keychain(&args.state_dir)?;
    let owner = open_owner_vault_with_cache(&args.state_dir, Arc::clone(&args.owner_unlock_cache))?;
    let Some(rec) = store.get_pen(&args.group_id).cloned() else {
        return Ok(None);
    };
    if load_door_secret(&hot, &args.door_id)?.is_none() {
        return Ok(None);
    }
    let client = RegistryClient::for_state_dir(
        &args.state_dir,
        rec.registry_url.clone(),
        args.allow_insecure_http,
    )?;
    let sk_opener = resolve_door_opener_key(&hot, &owner, args.group_id, &args.door_id)?;
    let batch =
        match fetch_and_verify_door_drops(&hot, &client, &sk_opener, &args.door_id).await {
            Ok(b) => b,
            Err(err) if is_door_closed_error(&err) => return Ok(None),
            Err(err) => return Err(err),
        };

    let mut stale_or_invalid_ids: Vec<[u8; 32]> = batch.invalid_drop_ids.clone();

    if batch.drops.is_empty() {
        let mut pending_buf_count = batch.total_raw_drops;
        if !stale_or_invalid_ids.is_empty()
            && let Ok(deleted) = ack_pobox_door_drops(
                &client,
                &sk_opener,
                &args.group_id,
                &args.door_id,
                &stale_or_invalid_ids,
            )
            .await
        {
            pending_buf_count = pending_buf_count.saturating_sub(deleted as usize);
        }
        args.pending_drops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        return Ok(Some(ActiveDoorView {
            window_id_hex: args.door_id_hex.clone(),
            pen_slug: args.pen_slug.clone(),
            door_code: (*args.door_key_display).clone(),
            door_kind: args.door_kind,
            role_label: door_kind_label(args.door_kind).to_owned(),
            expires_label: format_remaining_ttl(args.expires_at_unix, now_unix),
            knocks_count: pending_buf_count as u64,
            max_knocks: u64::from(args.max_drops),
            pending_knocks: Vec::new(),
        }));
    }

    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, &sk_opener, &args.group_id).await?;
    let mut hydrated =
        load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_opener).await?;
    if args.door_kind == DoorKind::JoinPen {
        reconcile_retired_handles_with_state(&state, &mut hydrated.snapshot, now_unix);
    }
    let owner_handle = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .and_then(|m| normalize_member_handle(&m.handle).ok());
    let own_member_handle = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .map(|m| m.handle.clone());

    let dismissed = args
        .dismissed_knocks
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut next_pending: HashMap<String, VerifiedPoboxDrop> = HashMap::new();
    let mut pending_knocks: Vec<PendingDoorKnockView> = Vec::new();

    for drop in batch.drops {
        if drop.door_kind != args.door_kind {
            continue;
        }
        if drop.door_kind == DoorKind::AddOwnDevice && drop.knock.wants_host {
            stale_or_invalid_ids.push(drop.drop_id);
            continue;
        }
        if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
            stale_or_invalid_ids.push(drop.drop_id);
            continue;
        }
        if state.active_devices().contains_key(&drop.knock.pk_device) {
            let needs_owner_own_backfill = args.door_kind == DoorKind::AddOwnDevice
                && drop.door.opener_pubkey == rec.device_pubkey
                && !hydrated
                    .snapshot
                    .members
                    .contains_key(&drop.knock.pk_device);
            let needs_join_backfill = args.door_kind == DoorKind::JoinPen
                && !hydrated
                    .snapshot
                    .members
                    .contains_key(&drop.knock.pk_device);
            if !needs_owner_own_backfill && !needs_join_backfill {
                stale_or_invalid_ids.push(drop.drop_id);
            }
            continue;
        }
        let knock_id = hex::encode(drop.drop_id);
        if dismissed.contains(&knock_id) || next_pending.contains_key(&knock_id) {
            continue;
        }
        let (display_handle, is_owner_handle_collision, pending_restore_member_id, retired_warning) =
            match args.door_kind {
                DoorKind::JoinPen => {
                    let Ok(norm_handle) = normalize_member_handle_for_write(&drop.knock.handle)
                    else {
                        stale_or_invalid_ids.push(drop.drop_id);
                        continue;
                    };
                    let collision = owner_handle.as_deref() == Some(norm_handle.as_str());
                    let (restore_mid, retired_warn) = if hydrated.snapshot.uses_phase_b_identity()
                        && hydrated.snapshot.retired_handles.contains_key(&norm_handle)
                    {
                        match inspect_pending_restore_for_handle(
                            &rec,
                            &hydrated.snapshot,
                            &state,
                            &norm_handle,
                            now_unix,
                        ) {
                            PendingRestoreStatus::Active(pending) => {
                                let mid_hex = hex::encode(pending.member_id);
                                let warn = format!(
                                    "WARNING: RESTORES @{norm_handle}'s original identity (member_id {mid_hex}) — they will inherit all app accounts keyed to @{norm_handle}."
                                );
                                (Some(mid_hex), Some(warn))
                            }
                            PendingRestoreStatus::Expired => (
                                None,
                                Some(format!(
                                    "Retired handle '@{norm_handle}': 7-day restore window expired (approval will fail closed)."
                                )),
                            ),
                            PendingRestoreStatus::None | PendingRestoreStatus::Stale => (
                                None,
                                Some(format!(
                                    "Retired handle '@{norm_handle}': cannot reuse without `hogman member restore {norm_handle}` (approval will fail closed)."
                                )),
                            ),
                        }
                    } else {
                        (None, None)
                    };
                    (
                        drop.knock.handle.clone(),
                        collision,
                        restore_mid,
                        retired_warn,
                    )
                }
                DoorKind::AddOwnDevice => (
                    own_member_handle
                        .clone()
                        .unwrap_or_else(|| drop.knock.handle.clone()),
                    false,
                    None,
                    None,
                ),
            };
        let warning = if let Some(rw) = retired_warning {
            Some(rw)
        } else if is_owner_handle_collision {
            Some(
                "WARNING: knock uses the owner's handle; host/server role forced OFF (requires OWNER-HANDLE after SAS)."
                    .to_owned(),
            )
        } else if drop.knock.wants_host && !hydrated.snapshot.members_can_host {
            Some("Pen policy members_can_host=off: will approve as client-only.".to_owned())
        } else {
            None
        };
        pending_knocks.push(PendingDoorKnockView {
            knock_id: knock_id.clone(),
            door_id_hex: args.door_id_hex.clone(),
            door_kind: drop.door_kind,
            handle: display_handle,
            device_name: drop.knock.device_name.clone(),
            fingerprint: drop.fingerprint.clone(),
            wants_host: drop.knock.wants_host && !is_owner_handle_collision,
            sas_code: drop.sas.clone(),
            warning,
            is_owner_own_device: is_owner_handle_collision,
            pending_restore_member_id,
        });
        next_pending.insert(knock_id, drop);
    }

    let mut pending_buf_count = batch.total_raw_drops;
    if !stale_or_invalid_ids.is_empty()
        && let Ok(deleted) = ack_pobox_door_drops(
            &client,
            &sk_opener,
            &args.group_id,
            &args.door_id,
            &stale_or_invalid_ids,
        )
        .await
    {
        pending_buf_count = pending_buf_count.saturating_sub(deleted as usize);
    }

    *args.pending_drops.lock().unwrap_or_else(|e| e.into_inner()) = next_pending;

    Ok(Some(ActiveDoorView {
        window_id_hex: args.door_id_hex.clone(),
        pen_slug: args.pen_slug.clone(),
        door_code: (*args.door_key_display).clone(),
        door_kind: args.door_kind,
        role_label: door_kind_label(args.door_kind).to_owned(),
        expires_label: format_remaining_ttl(args.expires_at_unix, now_unix),
        knocks_count: pending_buf_count as u64,
        max_knocks: u64::from(args.max_drops),
        pending_knocks,
    }))
}

// ---------------------------------------------------------------------------
// Standalone PO Box approval inspection & commit helpers (all 4 request types)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct InspectedJoinDrop {
    pub door_id_hex: String,
    pub knock_id: String,
    pub drop: VerifiedPoboxDrop,
    pub is_owner_handle_collision: bool,
    pub pending_restore_member_id: Option<String>,
    pub needs_backfill_only: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InspectedAddOwnDrop {
    pub door_id_hex: String,
    pub knock_id: String,
    pub handle: String,
    pub drop: VerifiedPoboxDrop,
    pub needs_backfill_only: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingApprovalsSnapshot {
    pub pen_slug: String,
    pub join_drops: Vec<InspectedJoinDrop>,
    pub add_own_drops: Vec<InspectedAddOwnDrop>,
    pub owner_requests: Vec<VerifiedOwnerDeviceAdd>,
    pub auto_handled_notes: Vec<String>,
    pub invalid_owner_requests: usize,
    pub vault_locked: bool,
}

impl PendingApprovalsSnapshot {
    /// Projects all 4 real PO Box request types into [`PenPendingApprovals`] for `[4] Doors & Requests`.
    pub(crate) fn into_pen_pending_approvals(self, now_unix: i64) -> PenPendingApprovals {
        let mut items = Vec::with_capacity(
            self.join_drops.len() + self.add_own_drops.len() + self.owner_requests.len(),
        );
        for d in self.join_drops {
            if d.needs_backfill_only {
                items.push(PendingRequestItem::JoinBackfill {
                    door_id_hex: d.door_id_hex,
                    knock_id: d.knock_id,
                    handle: d.drop.knock.handle,
                    device_name: d.drop.knock.device_name,
                    fingerprint: d.drop.fingerprint,
                    is_owner_handle_collision: d.is_owner_handle_collision,
                    pending_restore_member_id: d.pending_restore_member_id,
                });
            } else {
                items.push(PendingRequestItem::JoinDrop {
                    door_id_hex: d.door_id_hex,
                    knock_id: d.knock_id,
                    handle: d.drop.knock.handle,
                    device_name: d.drop.knock.device_name,
                    fingerprint: d.drop.fingerprint,
                    wants_host: d.drop.knock.wants_host && !d.is_owner_handle_collision,
                    sas_code: d.drop.sas,
                    is_owner_handle_collision: d.is_owner_handle_collision,
                    pending_restore_member_id: d.pending_restore_member_id,
                    from_live_door: false,
                });
            }
        }
        for d in self.add_own_drops {
            if d.needs_backfill_only {
                items.push(PendingRequestItem::AddOwnBackfill {
                    door_id_hex: d.door_id_hex,
                    knock_id: d.knock_id,
                    handle: d.handle,
                    device_name: d.drop.knock.device_name,
                    fingerprint: d.drop.fingerprint,
                    sas_code: d.drop.sas,
                });
            } else {
                items.push(PendingRequestItem::AddOwnDrop {
                    door_id_hex: d.door_id_hex,
                    knock_id: d.knock_id,
                    handle: d.handle,
                    device_name: d.drop.knock.device_name,
                    fingerprint: d.drop.fingerprint,
                    sas_code: d.drop.sas,
                    from_live_door: false,
                });
            }
        }
        for req in self.owner_requests {
            items.push(PendingRequestItem::OwnerDeviceAdd {
                msg_id_hex: hex::encode(req.msg_id),
                authoritative_handle: req.authoritative_handle,
                requester_device_name: req.requester_device_name,
                new_device_name: req.knock.device_name,
                fingerprint: req.fingerprint,
            });
        }
        PenPendingApprovals {
            items,
            invalid_owner_requests: self.invalid_owner_requests,
            last_checked_unix: now_unix,
            vault_locked: self.vault_locked,
        }
    }
}

/// Inspects all open PO Box door drops (for both owners and non-owners) and (for owners) pending
/// owner-lane `DeviceAddRequest`s for `pen_slug`.
///
/// Only runs recovery writes (directory backfill / auto-ack of already-active or revoked owner
/// requests) when `auto_handle_recovery == true` (explicit `r` / `a`), NEVER during passive listing.
pub(crate) async fn inspect_pen_pending_approvals(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    auto_handle_recovery: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<PendingApprovalsSnapshot> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let _ = sweep_expired_doors(&store, &hot)?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    let master_seed = load_or_init_master_seed(&hot)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
    let mut vault_locked = false;
    let owner_sk_opt = match load_owner_secret_key_opt(&owner, rec.group_id) {
        Ok(opt) => opt,
        Err(err) if is_owner_vault_locked_error(&err) => {
            vault_locked = true;
            None
        }
        Err(err) => return Err(err),
    };
    let sync_sk = owner_sk_opt.as_ref().unwrap_or(&sk_member);
    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, sync_sk, &rec.group_id).await?;
    let owner_info = owner.inspect_owner_state(rec.group_id)?;
    let is_owner_device = owner_info.active_pk_owner == Some(state.pk_owner());
    let is_owner = owner_sk_opt
        .as_ref()
        .is_some_and(|sk| sk.public_key() == state.pk_owner());

    let mut hydrated =
        load_or_hydrate_directory(&store, &hot, &state, Some(&client), sync_sk).await?;
    let inspect_now_unix = unix_now_secs();
    if is_owner {
        reconcile_retired_handles_with_state(&state, &mut hydrated.snapshot, inspect_now_unix);
    }
    let own_handle = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .map(|m| m.handle.clone());
    let owner_handle = own_handle
        .as_deref()
        .and_then(|h| normalize_member_handle(h).ok());

    let door_ids: Vec<[u8; POBOX_ID_LEN]> = list_door_index(&store)?
        .into_iter()
        .filter(|e| e.group_id_hex == rec.group_id.to_hex())
        .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
        .collect();

    let mut join_drops = Vec::new();
    let mut add_own_drops = Vec::new();
    let mut auto_handled_notes = Vec::new();

    for door_id in door_ids {
        if load_door_secret(&hot, &door_id)?.is_none() {
            continue;
        }
        let door_id_hex = hex::encode(door_id);
        let sk_opener = match resolve_door_opener_key(&hot, &owner, rec.group_id, &door_id) {
            Ok(sk) => sk,
            Err(err) if is_owner_vault_locked_error(&err) => {
                vault_locked = true;
                continue;
            }
            Err(err) => return Err(err),
        };
        let batch =
            match fetch_and_verify_door_drops(&hot, &client, &sk_opener, &door_id).await {
                Ok(b) => b,
                Err(err) if is_door_closed_error(&err) => continue,
                Err(err) => return Err(err),
            };

        let mut ack_drop_ids: Vec<[u8; 32]> = Vec::new();
        if auto_handle_recovery
            && ((is_owner && batch.door_kind == DoorKind::JoinPen)
                || batch.door_kind == DoorKind::AddOwnDevice)
        {
            ack_drop_ids.extend_from_slice(&batch.invalid_drop_ids);
        }

        for drop in batch.drops {
            if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                if auto_handle_recovery
                    && ((is_owner && drop.door_kind == DoorKind::JoinPen)
                        || drop.door_kind == DoorKind::AddOwnDevice)
                {
                    ack_drop_ids.push(drop.drop_id);
                }
                continue;
            }
            let knock_id = hex::encode(drop.drop_id);
            match drop.door_kind {
                DoorKind::JoinPen if is_owner => {
                    let Ok(norm_handle) = normalize_member_handle_for_write(&drop.knock.handle)
                    else {
                        if auto_handle_recovery {
                            ack_drop_ids.push(drop.drop_id);
                        }
                        continue;
                    };
                    let is_owner_handle_collision =
                        owner_handle.as_deref() == Some(norm_handle.as_str());
                    let pending_restore_member_id = if hydrated.snapshot.uses_phase_b_identity()
                        && hydrated.snapshot.retired_handles.contains_key(&norm_handle)
                    {
                        match inspect_pending_restore_for_handle(
                            &rec,
                            &hydrated.snapshot,
                            &state,
                            &norm_handle,
                            inspect_now_unix,
                        ) {
                            PendingRestoreStatus::Active(pending) => {
                                Some(hex::encode(pending.member_id))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let handle_is_retired = hydrated.snapshot.uses_phase_b_identity()
                        && hydrated.snapshot.retired_handles.contains_key(&norm_handle);
                    if state.active_devices().contains_key(&drop.knock.pk_device) {
                        if hydrated
                            .snapshot
                            .members
                            .contains_key(&drop.knock.pk_device)
                        {
                            if auto_handle_recovery {
                                ack_drop_ids.push(drop.drop_id);
                            }
                            continue;
                        }
                        if auto_handle_recovery && !is_owner_handle_collision && !handle_is_retired
                        {
                            let sk_owner = owner_sk_opt.as_ref().expect("is_owner");
                            if let Ok(Some(_)) = backfill_join_drop_directory_if_missing(
                                &mut store,
                                &hot,
                                &owner,
                                &client,
                                sk_owner,
                                &state,
                                &mut hydrated,
                                &rec.device_pubkey,
                                &drop.knock.pk_device,
                                norm_handle.clone(),
                                drop.knock.device_name.clone(),
                                false,
                                None,
                            )
                            .await
                            {
                                ack_drop_ids.push(drop.drop_id);
                                auto_handled_notes.push(format!(
                                    "Backfilled missing directory entry for '{}' ({}).",
                                    sanitize_single_line(&norm_handle),
                                    sanitize_single_line(&drop.knock.device_name)
                                ));
                                continue;
                            }
                        }
                        join_drops.push(InspectedJoinDrop {
                            door_id_hex: door_id_hex.clone(),
                            knock_id,
                            drop,
                            is_owner_handle_collision,
                            pending_restore_member_id,
                            needs_backfill_only: true,
                        });
                    } else {
                        join_drops.push(InspectedJoinDrop {
                            door_id_hex: door_id_hex.clone(),
                            knock_id,
                            drop,
                            is_owner_handle_collision,
                            pending_restore_member_id,
                            needs_backfill_only: false,
                        });
                    }
                }
                DoorKind::AddOwnDevice => {
                    if drop.knock.wants_host {
                        if auto_handle_recovery {
                            ack_drop_ids.push(drop.drop_id);
                        }
                        auto_handled_notes.push(format!(
                            "Rejected AddOwnDevice drop for '{}': server/host role is forbidden.",
                            sanitize_single_line(&drop.knock.device_name)
                        ));
                        continue;
                    }
                    if state.active_devices().contains_key(&drop.knock.pk_device) {
                        if is_owner_device
                            && drop.door.opener_pubkey == rec.device_pubkey
                            && !hydrated
                                .snapshot
                                .members
                                .contains_key(&drop.knock.pk_device)
                        {
                            // Never silently auto-backfill an own-device directory entry without
                            // explicit 6-digit SAS verification: surface it for the SAS backfill
                            // modal instead.
                            let handle = own_handle
                                .clone()
                                .unwrap_or_else(|| drop.knock.handle.clone());
                            add_own_drops.push(InspectedAddOwnDrop {
                                door_id_hex: door_id_hex.clone(),
                                knock_id,
                                handle,
                                drop,
                                needs_backfill_only: true,
                            });
                            continue;
                        }
                        if auto_handle_recovery {
                            ack_drop_ids.push(drop.drop_id);
                        }
                        continue;
                    }
                    let handle = own_handle
                        .clone()
                        .unwrap_or_else(|| drop.knock.handle.clone());
                    add_own_drops.push(InspectedAddOwnDrop {
                        door_id_hex: door_id_hex.clone(),
                        knock_id,
                        handle,
                        drop,
                        needs_backfill_only: false,
                    });
                }
                _ => {}
            }
        }

        if auto_handle_recovery && !ack_drop_ids.is_empty() {
            let _ =
                ack_pobox_door_drops(&client, &sk_opener, &rec.group_id, &door_id, &ack_drop_ids)
                    .await;
        }
    }

    let mut owner_requests = Vec::new();
    let mut invalid_owner_requests = 0usize;
    if is_owner && let Some(ref sk_owner) = owner_sk_opt {
        let req_batch =
            list_pobox_owner_requests(&mut store, &hot, &owner, &client, sk_owner, &rec.group_id)
                .await?;
        invalid_owner_requests = req_batch.invalid_count;
        for req in req_batch.requests {
            if req.already_active || req.already_revoked {
                if auto_handle_recovery {
                    let action = process_pobox_owner_request(
                        &mut store, &hot, &owner, &client, sk_owner, &req, false, false,
                    )
                    .await?;
                    if let OwnerRequestAction::BackfilledDirectoryAndAcked {
                        handle,
                        device_name,
                        ..
                    } = action
                    {
                        auto_handled_notes.push(format!(
                            "Backfilled directory entry for '{}' ({}) and acknowledged.",
                            sanitize_single_line(&handle),
                            sanitize_single_line(&device_name)
                        ));
                    }
                }
            } else {
                owner_requests.push(req);
            }
        }
    }

    Ok(PendingApprovalsSnapshot {
        pen_slug: rec.pen_slug,
        join_drops,
        add_own_drops,
        owner_requests,
        auto_handled_notes,
        invalid_owner_requests,
        vault_locked,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_pobox_join_approval(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    client_only: bool,
    confirm_owner_handle: bool,
    confirmed_restore_handle: Option<&str>,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<(PoboxApprovedDevice, bool)> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key_opt(&owner, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&hot, &client, &sk_owner, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::JoinPen && hex::encode(d.drop_id) == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;

    let close_door_after = batch.max_drops == 1;
    let approved = approve_pobox_join_drop(
        &mut store,
        &hot,
        &owner,
        &client,
        &sk_owner,
        drop,
        true,
        client_only,
        None,
        confirm_owner_handle,
        confirmed_restore_handle,
        close_door_after,
        false,
    )
    .await?;

    let door_closed = approved.door_closed;
    Ok((approved, door_closed))
}

/// Declines a standalone (e.g. shell-opened) PO Box door knock by acknowledging/deleting its drop
/// on the registry to immediately free the pending buffer slot.
pub(crate) async fn decline_pobox_door_drop(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<bool> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    if load_door_secret(&hot, &door_id)?.is_none() {
        return Ok(false);
    }
    let sk_opener = resolve_door_opener_key(&hot, &owner, rec.group_id, &door_id)?;
    let batch = match fetch_and_verify_door_drops(&hot, &client, &sk_opener, &door_id).await {
        Ok(b) => b,
        Err(err) if is_door_closed_error(&err) => return Ok(false),
        Err(err) => return Err(err),
    };
    let Some(drop) = batch
        .drops
        .iter()
        .find(|d| hex::encode(d.drop_id) == knock_id)
    else {
        return Ok(false);
    };
    let deleted = ack_pobox_door_drops(
        &client,
        &sk_opener,
        &rec.group_id,
        &door_id,
        &[drop.drop_id],
    )
    .await?;
    Ok(deleted > 0)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_pobox_join_backfill(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    confirm_owner_handle: bool,
    confirmed_restore_handle: Option<&str>,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<Option<(String, String, u64)>> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key_opt(&owner, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&hot, &client, &sk_owner, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::JoinPen && hex::encode(d.drop_id) == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;
    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id).await?;
    let mut hydrated =
        load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_owner).await?;
    let norm_handle = normalize_member_handle_for_write(&drop.knock.handle)?;
    let res = backfill_join_drop_directory_if_missing(
        &mut store,
        &hot,
        &owner,
        &client,
        &sk_owner,
        &state,
        &mut hydrated,
        &rec.device_pubkey,
        &drop.knock.pk_device,
        norm_handle.clone(),
        drop.knock.device_name.clone(),
        confirm_owner_handle,
        confirmed_restore_handle,
    )
    .await?;
    if res.is_some()
        || hydrated
            .snapshot
            .members
            .contains_key(&drop.knock.pk_device)
    {
        let _ = ack_pobox_door_drops(&client, &sk_owner, &rec.group_id, &door_id, &[drop.drop_id])
            .await;
    }
    Ok(res.map(|dir_seq| (norm_handle, drop.knock.device_name.clone(), dir_seq)))
}

/// Commits an owner-opened `AddOwnDevice` directory backfill ONLY after constant-time verification
/// of the operator-typed 6-digit SAS against the live door drop's full-transcript SAS.
pub(crate) async fn commit_pobox_add_own_backfill(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    typed_sas: &str,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<Option<(String, String, u64)>> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let master_seed = load_or_init_master_seed(&hot)?;
    let sk_opener = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&hot, &client, &sk_opener, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::AddOwnDevice && hex::encode(d.drop_id) == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;
    if drop.door.opener_pubkey != rec.device_pubkey {
        bail!(
            "AddOwnDevice door opener_pubkey does not match this owner device key in pen '{pen_slug}'"
        );
    }
    if !verify_typed_sas(&drop.sas, typed_sas) {
        bail!("verification code mismatch; refusing own-device directory backfill");
    }
    let sk_owner = load_owner_secret_key_opt(&owner, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id).await?;
    let mut hydrated =
        load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_owner).await?;
    let res = backfill_owner_own_device_directory_if_missing(
        &mut store,
        &hot,
        &owner,
        &client,
        &sk_owner,
        &state,
        &mut hydrated,
        &rec.device_pubkey,
        &drop.knock.pk_device,
        drop.knock.device_name.clone(),
        true,
    )
    .await?;
    if res.is_some()
        || hydrated
            .snapshot
            .members
            .contains_key(&drop.knock.pk_device)
    {
        let _ = ack_pobox_door_drops(
            &client,
            &sk_opener,
            &rec.group_id,
            &door_id,
            &[drop.drop_id],
        )
        .await;
    }
    Ok(res.map(|(handle, dir_seq)| (handle, drop.knock.device_name.clone(), dir_seq)))
}

/// Outcome of committing an `AddOwnDevice` door drop from `[4] Doors & Requests`:
/// owners approve their own device directly in a single step (`#6111`), while non-owner
/// members forward the SAS-verified request to `pobox/owner`.
#[derive(Debug, Clone)]
pub(crate) enum AddOwnCommitOutcome {
    ApprovedByOwner(Box<PoboxApprovedDevice>),
    ForwardedToOwner(ForwardedDeviceAdd),
}

pub(crate) async fn commit_pobox_add_own_forward(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    client_only: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<AddOwnCommitOutcome> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let master_seed = load_or_init_master_seed(&hot)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&hot, &client, &sk_member, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::AddOwnDevice && hex::encode(d.drop_id) == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;

    let local_pk_owner = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten()
        .map_or(rec.pk_owner, |st| st.pk_owner());
    let owner_info = owner.inspect_owner_state(rec.group_id)?;
    if owner_info.active_pk_owner == Some(local_pk_owner)
        && drop.door.opener_pubkey == rec.device_pubkey
    {
        let sk_owner = load_owner_secret_key_opt(&owner, rec.group_id)?
            .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
        let approved = approve_pobox_owner_own_device_drop(
            &mut store,
            &hot,
            &owner,
            &client,
            &sk_owner,
            &sk_member,
            drop,
            true,
            client_only,
            false,
        )
        .await?;
        Ok(AddOwnCommitOutcome::ApprovedByOwner(Box::new(approved)))
    } else {
        let forwarded =
            forward_device_add_to_owner(&mut store, &hot, &client, &sk_member, drop, true).await?;
        Ok(AddOwnCommitOutcome::ForwardedToOwner(forwarded))
    }
}

pub(crate) async fn commit_pobox_owner_device_add(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    msg_id_hex: &str,
    client_only: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<OwnerRequestAction> {
    let msg_id_bytes =
        hex::decode(msg_id_hex.trim()).with_context(|| format!("invalid msg_id '{msg_id_hex}'"))?;
    let msg_id: [u8; POBOX_ID_LEN] = msg_id_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("msg_id must be 16 bytes (32 hex chars)"))?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key_opt(&owner, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let req_batch =
        list_pobox_owner_requests(&mut store, &hot, &owner, &client, &sk_owner, &rec.group_id)
            .await?;
    let req = req_batch
        .requests
        .iter()
        .find(|r| r.msg_id == msg_id)
        .ok_or_else(|| {
            anyhow::anyhow!("owner device-add request {msg_id_hex} is no longer pending")
        })?;
    process_pobox_owner_request(
        &mut store,
        &hot,
        &owner,
        &client,
        &sk_owner,
        req,
        client_only,
        false,
    )
    .await
}

#[cfg(test)]
mod unit_tests {
    use super::is_door_closed_error;
    use crate::registry_client::RegistryClientError;

    #[test]
    fn is_door_closed_error_matches_typed_404_only() {
        let http_404: anyhow::Error = RegistryClientError::HttpStatus {
            status: 404,
            code: None,
            message: "door not found".to_owned(),
        }
        .into();
        assert!(is_door_closed_error(&http_404));

        // Wrapped with anyhow context must still downcast through the error chain.
        let wrapped_404 = http_404.context("polling active door");
        assert!(is_door_closed_error(&wrapped_404));

        // Non-404 HTTP status containing "404" or "closed" in body text must NOT falsely match.
        let http_500: anyhow::Error = RegistryClientError::HttpStatus {
            status: 500,
            code: None,
            message: "upstream proxy 404 closed expired not found".to_owned(),
        }
        .into();
        assert!(!is_door_closed_error(&http_500));

        // Arbitrary transport/anyhow errors mentioning "404" or "not found" must NOT match.
        let transport_err: anyhow::Error =
            RegistryClientError::Transport("connection closed after 404ms".to_owned()).into();
        assert!(!is_door_closed_error(&transport_err));

        let plain_err = anyhow::anyhow!("something 404 closed expired not found");
        assert!(!is_door_closed_error(&plain_err));
    }
}
