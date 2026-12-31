//! Live Unified PO Box door poller task and thin [`DoorController`] glue for `hogman vt100`.
//!
//! All inspection, drop classification, liveness checking, approval commit, and close business
//! logic lives in [`crate::ops::pobox_door::workflow`]. This module only manages the async
//! background poller task and maps workflow structs into TUI view models.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::bail;
use hogman_dag::GroupId;
use hogman_dag::pobox::{DoorKind, POBOX_ID_LEN};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use zeroize::Zeroizing;

pub(crate) use crate::ops::pobox_door::parse_door_id_hex;
pub(crate) use crate::ops::pobox_door::workflow::{
    ApprovalAction, ApprovalOutcome, PendingApprovalsSnapshot, commit_approval, door_kind_label,
    inspect_pen_pending_approvals,
};
use crate::ops::pobox_door::workflow::{
    PersistedDoorLiveness, approve_verified_door_drop, check_persisted_door_liveness,
    close_single_door_for_pen, is_owner_vault_locked_error, list_pen_open_door_ids,
    poll_active_door_drops,
};
use crate::ops::pobox_door::{
    OpenedPoboxDoor, VerifiedPoboxDrop, ack_pobox_door_drops, open_pobox_door,
    resolve_door_opener_key, sweep_expired_doors, validate_max_drops,
};
use crate::ops::{resolve_pen, unix_now_secs};
use crate::registry_client::RegistryClient;
use crate::client_state::{
    ClientStore, OwnerUnlockCache, list_door_index, open_hot_keychain,
    open_owner_vault_with_cache,
};

use super::app::{
    AttachDoorOutcome, DoorController, DoorEvent, DoorFuture, DoorKnockDecision,
    DoorKnockResolution,
};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{
    ActiveDoorView, LogLevel, PenPendingApprovals, PendingDoorKnockView, PendingRequestItem,
};

const DOOR_POLL_INTERVAL: Duration = Duration::from_secs(2);
const DOOR_EVENT_CHANNEL_CAPACITY: usize = 64;

pub(crate) fn format_remaining_ttl(expires_at_unix: i64, now_unix: i64) -> String {
    let rem = expires_at_unix.saturating_sub(now_unix);
    if rem <= 0 {
        return "expired".to_owned();
    }
    if rem >= 86_400 {
        format!("{}d left", (rem + 43_199) / 86_400)
    } else if rem >= 3_600 {
        format!("{}h left", (rem + 1_799) / 3_600)
    } else if rem >= 60 {
        format!("{}m left", (rem + 29) / 60)
    } else {
        format!("{rem}s left")
    }
}

/// Projects a [`PendingApprovalsSnapshot`] from `hogman-client-ops` into TUI `[4] Doors & Requests` items.
pub(crate) fn pending_approvals_from_snapshot(
    snap: PendingApprovalsSnapshot,
    now_unix: i64,
) -> PenPendingApprovals {
    let mut items = Vec::with_capacity(
        snap.join_drops.len() + snap.add_own_drops.len() + snap.owner_requests.len(),
    );
    for d in snap.join_drops {
        items.push(if d.needs_backfill_only {
            PendingRequestItem::JoinBackfill {
                door_id_hex: d.door_id_hex,
                knock_id: d.knock_id,
                handle: d.drop.knock.handle,
                device_name: d.drop.knock.device_name,
                fingerprint: d.drop.fingerprint,
                is_owner_handle_collision: d.is_owner_handle_collision,
                pending_restore_member_id: d.pending_restore_member_id,
            }
        } else {
            PendingRequestItem::JoinDrop {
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
            }
        });
    }
    for d in snap.add_own_drops {
        items.push(if d.needs_backfill_only {
            PendingRequestItem::AddOwnBackfill {
                door_id_hex: d.door_id_hex,
                knock_id: d.knock_id,
                handle: d.handle,
                device_name: d.drop.knock.device_name,
                fingerprint: d.drop.fingerprint,
                sas_code: d.drop.sas,
            }
        } else {
            PendingRequestItem::AddOwnDrop {
                door_id_hex: d.door_id_hex,
                knock_id: d.knock_id,
                handle: d.handle,
                device_name: d.drop.knock.device_name,
                fingerprint: d.drop.fingerprint,
                sas_code: d.drop.sas,
                from_live_door: false,
            }
        });
    }
    for req in snap.owner_requests {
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
        invalid_owner_requests: snap.invalid_owner_requests,
        last_checked_unix: now_unix,
        vault_locked: snap.vault_locked,
    }
}

#[derive(Debug)]
struct ActivePoboxSession {
    door_id: [u8; POBOX_ID_LEN],
    door_id_hex: String,
    group_id: GroupId,
    pen_slug: String,
    max_drops: u8,
    poll_task: JoinHandle<()>,
    event_rx: mpsc::Receiver<DoorEvent>,
    pending_drops: Arc<Mutex<HashMap<String, VerifiedPoboxDrop>>>,
    dismissed_knocks: Arc<Mutex<HashSet<String>>>,
    poll_resolve_lock: Arc<tokio::sync::Mutex<()>>,
    closed: Arc<AtomicBool>,
}

/// Live Unified PO Box [`DoorController`] backing `o`, `c`, and live knock arrival in `hogman vt100`.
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
    pub fn new(state_dir: PathBuf, allow_insecure_http: bool) -> Self {
        Self::with_unlock_cache(
            state_dir,
            allow_insecure_http,
            Arc::new(OwnerUnlockCache::new()),
        )
    }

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

    fn install_session(&mut self, opened: OpenedPoboxDoor) -> ActiveDoorView {
        if let Some(prev) = self.stop_active_poller()
            && prev.door_id != opened.door_id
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

        let door_id_hex = hex::encode(opened.door_id);
        let view = ActiveDoorView {
            window_id_hex: door_id_hex.clone(),
            pen_slug: opened.pen_slug.clone(),
            door_code: (*opened.door_key).clone(),
            door_kind: opened.door_kind,
            role_label: door_kind_label(opened.door_kind).to_owned(),
            expires_label: format_remaining_ttl(opened.expires_at_unix, unix_now_secs()),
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
            max_drops: opened.max_drops,
            poll_task,
            event_rx,
            pending_drops,
            dismissed_knocks,
            poll_resolve_lock,
            closed,
        });
        view
    }

    fn dismiss_live_knock(&self, door_id_hex: &str, knock_id: &str) {
        if let Some(ref sess) = self.active
            && sess.door_id_hex == door_id_hex
        {
            sess.dismissed_knocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(knock_id.to_owned());
            sess.pending_drops
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(knock_id);
        }
    }

    fn open_store_handles(
        &self,
    ) -> anyhow::Result<(
        ClientStore,
        crate::client_state::HotKeychain,
        crate::client_state::OwnerKeyVault,
    )> {
        let store = ClientStore::open(self.state_dir.clone())?;
        let hot = open_hot_keychain(&self.state_dir)?;
        let owner = open_owner_vault_with_cache(
            &self.state_dir,
            Arc::clone(&self.owner_unlock_cache),
        )?;
        Ok((store, hot, owner))
    }

    fn open_pen_io(
        &self,
        group_id: GroupId,
        pen_slug: &str,
    ) -> anyhow::Result<(
        ClientStore,
        crate::client_state::HotKeychain,
        crate::client_state::OwnerKeyVault,
        crate::client_state::PenClientRecord,
        RegistryClient,
    )> {
        let (store, hot, owner) = self.open_store_handles()?;
        let rec = store
            .get_pen(&group_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("pen '{pen_slug}' not found"))?;
        let client = RegistryClient::for_state_dir(
            &self.state_dir,
            rec.registry_url.clone(),
            self.allow_insecure_http,
        )?;
        Ok((store, hot, owner, rec, client))
    }

    fn lookup_live_drop(
        &self,
        door_id_hex: &str,
        knock_id: &str,
    ) -> anyhow::Result<LiveDropContext> {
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
            .get(knock_id)
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "pending door drop {knock_id} is no longer available; press r to refresh"
                )
            })?;
        Ok(LiveDropContext {
            drop,
            group_id: sess.group_id,
            door_id: sess.door_id,
            max_drops: sess.max_drops,
            pen_slug: sess.pen_slug.clone(),
            lock: Arc::clone(&sess.poll_resolve_lock),
        })
    }
}

struct LiveDropContext {
    drop: VerifiedPoboxDrop,
    group_id: GroupId,
    door_id: [u8; POBOX_ID_LEN],
    max_drops: u8,
    pen_slug: String,
    lock: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for PoboxDoorController {
    fn drop(&mut self) {
        let _ = self.stop_active_poller();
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
            let (mut store, hot, owner) = self.open_store_handles()?;
            let _ = sweep_expired_doors(&store, &hot)?;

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
            Ok(self.install_session(opened))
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
            let client = RegistryClient::for_state_dir(
                &self.state_dir,
                rec.registry_url.clone(),
                self.allow_insecure_http,
            )?;
            match check_persisted_door_liveness(&store, &hot, &client, rec.group_id, &door_id)
                .await?
            {
                PersistedDoorLiveness::MissingLocalSecret => {
                    Ok(AttachDoorOutcome::MissingLocalSecret)
                }
                PersistedDoorLiveness::RemoteClosedOrExpired => {
                    if self.active.as_ref().is_some_and(|s| s.door_id == door_id) {
                        let _ = self.stop_active_poller();
                    }
                    Ok(AttachDoorOutcome::RemoteClosedOrExpired)
                }
                PersistedDoorLiveness::Live(door) => {
                    Ok(AttachDoorOutcome::Attached(self.install_session(door)))
                }
                PersistedDoorLiveness::LiveUnverified { door, error } => {
                    let door_short: String = hex::encode(door_id).chars().take(8).collect();
                    let clean = sanitize_single_line(
                        &crate::registry_client::redact_invite_tokens(&format!("{error:#}")),
                    );
                    self.pending_events.push_back(DoorEvent::Log(
                        LogLevel::Warn,
                        format!(
                            "Could not verify door {door_short} on registry ({clean}); attached locally and live poller will retry.",
                        ),
                    ));
                    Ok(AttachDoorOutcome::Attached(self.install_session(door)))
                }
            }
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
            let (mut store, hot, owner) = self.open_store_handles()?;
            let _ = sweep_expired_doors(&store, &hot)?;

            let (target_group_id, target_door_ids): (GroupId, Vec<[u8; POBOX_ID_LEN]>) =
                if let Some(raw_id) = explicit_owned {
                    let door_id = parse_door_id_hex(&raw_id)?;
                    let door_hex = hex::encode(door_id);
                    let gid = if let Some(sess) =
                        self.active.as_ref().filter(|s| s.door_id == door_id)
                    {
                        sess.group_id
                    } else if let Some(entry) = list_door_index(&store)?
                        .into_iter()
                        .find(|e| e.door_id_hex.eq_ignore_ascii_case(&door_hex))
                    {
                        GroupId::from_hex(&entry.group_id_hex)?
                    } else if let Some(slug) = pen_owned {
                        resolve_pen(&store, &slug)?.group_id
                    } else {
                        bail!("no active pen selected to close door {door_hex}");
                    };
                    (gid, vec![door_id])
                } else if let Some(sess) = self.active.as_ref().filter(|s| {
                    pen_owned.is_none() || pen_owned.as_deref() == Some(s.pen_slug.as_str())
                }) {
                    (sess.group_id, vec![sess.door_id])
                } else if let Some(slug) = pen_owned {
                    let rec = resolve_pen(&store, &slug)?.clone();
                    let open_doors = list_pen_open_door_ids(&store, rec.group_id)?;
                    if open_doors.is_empty() {
                        return Ok(format!(
                            "No open PO Box door for pen '{}'.",
                            sanitize_single_line(&rec.pen_slug)
                        ));
                    }
                    (rec.group_id, open_doors)
                } else {
                    return Ok("No open PO Box door.".to_owned());
                };

            let mut any_closed = false;
            let mut last_slug = String::new();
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
                let (slug, closed) = close_single_door_for_pen(
                    &self.state_dir,
                    self.allow_insecure_http,
                    &mut store,
                    &hot,
                    &owner,
                    target_group_id,
                    target_door_id,
                )
                .await?;
                last_slug = slug;
                any_closed |= closed;
            }

            let safe_slug = sanitize_single_line(&last_slug);
            if any_closed {
                Ok(format!("Closed door for pen '{safe_slug}'."))
            } else {
                Ok(format!(
                    "Door for pen '{safe_slug}' was already closed or expired; local secret wiped."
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
                    let ctx = self.lookup_live_drop(&door_id_hex, &knock_id)?;
                    let _guard = ctx.lock.lock().await;
                    let (_store, hot, owner, _rec, client) =
                        self.open_pen_io(ctx.group_id, &ctx.pen_slug)?;
                    let sk_opener =
                        resolve_door_opener_key(&hot, &owner, ctx.group_id, &ctx.door_id)?;
                    ack_pobox_door_drops(
                        &client,
                        &sk_opener,
                        &ctx.group_id,
                        &ctx.door_id,
                        &[ctx.drop.drop_id],
                    )
                    .await?;
                    self.dismiss_live_knock(&door_id_hex, &knock_id);
                    Ok(DoorKnockResolution::Declined)
                }
                DoorKnockDecision::Approve {
                    door_id_hex,
                    knock_id,
                    client_only,
                    confirm_owner_handle,
                    confirm_restore_handle,
                } => {
                    let ctx = self.lookup_live_drop(&door_id_hex, &knock_id)?;
                    let _guard = ctx.lock.lock().await;
                    let (mut store, hot, owner, rec, client) =
                        self.open_pen_io(ctx.group_id, &ctx.pen_slug)?;
                    let outcome = approve_verified_door_drop(
                        &mut store,
                        &hot,
                        &owner,
                        &client,
                        &rec,
                        &ctx.drop,
                        ctx.max_drops,
                        client_only,
                        confirm_owner_handle,
                        confirm_restore_handle.as_deref(),
                        false,
                    )
                    .await?;
                    self.dismiss_live_knock(&door_id_hex, &knock_id);
                    match outcome {
                        ApprovalOutcome::ApprovedJoin(a) => {
                            if a.door_closed {
                                let _ = self.stop_active_poller();
                            }
                            Ok(DoorKnockResolution::ApprovedJoin {
                                pen_slug: a.pen_slug,
                                handle: a.handle,
                                device_name: a.device_name,
                                is_host: a.is_host,
                                entry_seq: a.entry_seq,
                                door_closed: a.door_closed,
                            })
                        }
                        ApprovalOutcome::ApprovedOwnerOwnDevice(a) => {
                            if a.door_closed {
                                let _ = self.stop_active_poller();
                            }
                            Ok(DoorKnockResolution::ApprovedOwnerOwnDevice {
                                pen_slug: a.pen_slug,
                                handle: a.handle,
                                device_name: a.device_name,
                                entry_seq: a.entry_seq,
                                door_closed: a.door_closed,
                            })
                        }
                        ApprovalOutcome::ForwardedToOwner(f) => {
                            if f.door_closed {
                                let _ = self.stop_active_poller();
                            }
                            Ok(DoorKnockResolution::ForwardedDeviceAdd {
                                pen_slug: ctx.pen_slug,
                                device_name: f.device_name,
                                door_closed: f.door_closed,
                            })
                        }
                        _ => bail!("unexpected live door approval outcome"),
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

            // I-152: serialize poller ticks against resolve_knock/close.
            let Ok(_poll_guard) = args.poll_resolve_lock.try_lock() else {
                continue;
            };
            if args.closed.load(Ordering::Acquire) {
                break;
            }

            let dismissed = args
                .dismissed_knocks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let poll_res = poll_active_door_drops(
                &args.state_dir,
                args.allow_insecure_http,
                &args.owner_unlock_cache,
                args.group_id,
                &args.door_id,
                args.door_kind,
                &dismissed,
                now_unix,
            )
            .await;

            match poll_res {
                Ok(Some(polled)) => {
                    last_error = None;
                    if paused_vault_locked {
                        paused_vault_locked = false;
                        let _ = args
                            .event_tx
                            .try_send(DoorEvent::VaultLocked { paused: false });
                    }
                    *args.pending_drops.lock().unwrap_or_else(|e| e.into_inner()) =
                        polled.pending_drops_by_id;
                    let pending_knocks = polled
                        .knocks
                        .into_iter()
                        .map(|k| PendingDoorKnockView {
                            knock_id: k.knock_id,
                            door_id_hex: args.door_id_hex.clone(),
                            door_kind: k.drop.door_kind,
                            handle: k.display_handle,
                            device_name: k.drop.knock.device_name,
                            fingerprint: k.drop.fingerprint,
                            wants_host: k.drop.knock.wants_host && !k.is_owner_handle_collision,
                            sas_code: k.drop.sas,
                            warning: k.warning,
                            is_owner_own_device: k.is_owner_handle_collision,
                            pending_restore_member_id: k.pending_restore_member_id,
                        })
                        .collect();
                    let view = ActiveDoorView {
                        window_id_hex: args.door_id_hex.clone(),
                        pen_slug: args.pen_slug.clone(),
                        door_code: (*args.door_key_display).clone(),
                        door_kind: args.door_kind,
                        role_label: door_kind_label(args.door_kind).to_owned(),
                        expires_label: format_remaining_ttl(args.expires_at_unix, now_unix),
                        knocks_count: polled.pending_buf_count as u64,
                        max_knocks: u64::from(args.max_drops),
                        pending_knocks,
                    };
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
