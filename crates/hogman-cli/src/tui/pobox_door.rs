//! Live Unified PO Box door controller and approval helpers for `hogman vt100`.
//!
//! Security invariants:
//! - Delegates strictly to [`crate::ops::pobox_door`] with zero duplicated crypto or policy logic.
//! - Supports both owners (`DoorKind::JoinPen`, `max_drops` in `1..=10`) and non-owners
//!   (`DoorKind::AddOwnDevice`, `max_drops` locked to `1`).
//! - NEVER logs `hgd1.` door keys via `tracing::*`.
//! - Exposes all 4 PO Box request types (`JoinDrop`, `JoinBackfill`, `AddOwnDrop`,
//!   `OwnerDeviceAdd`) and only runs recovery writes when `auto_handle_recovery == true`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::pobox::{DoorKind, DoorOpenPayload, POBOX_ID_LEN, POBOX_MAX_DROPS_LIMIT};
use hogman_dag::{
    CanonicalCbor, Ed25519SecretKey, GroupId, derive_pen_transport_key, normalize_member_handle,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::ops::pobox_door::{
    ForwardedDeviceAdd, OwnerRequestAction, PoboxApprovedDevice, VerifiedOwnerDeviceAdd,
    VerifiedPoboxDrop, approve_pobox_join_drop, backfill_join_drop_directory_if_missing,
    close_pobox_door, fetch_and_verify_door_drops, forward_device_add_to_owner,
    list_pobox_owner_requests, open_pobox_door, process_pobox_owner_request, sweep_expired_doors,
    validate_max_drops,
};
use crate::ops::{
    load_or_hydrate_directory, load_or_init_master_seed, load_owner_secret_key_opt, resolve_pen,
    sync_authority_state_from_registry, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, LocalFileKeychain, list_door_index, load_door_secret};

use super::app::{DoorController, DoorEvent, DoorFuture, DoorKnockDecision, DoorKnockResolution};
use super::sanitize::sanitize_single_line;
use super::state::{
    ActiveDoorView, LogLevel, PenPendingApprovals, PendingDoorKnockView, PendingRequestItem,
};

/// Polling cadence while a PO Box door is open inside `hogman vt100`.
const DOOR_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn parse_door_id_hex(raw: &str) -> anyhow::Result<[u8; POBOX_ID_LEN]> {
    let bytes = hex::decode(raw.trim()).map_err(|e| anyhow::anyhow!("invalid door_id hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("door_id must be 16 bytes (32 hex chars)"))
}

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

fn resolve_door_opener_key(
    keychain: &LocalFileKeychain,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<Ed25519SecretKey> {
    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_member = derive_pen_transport_key(&master_seed, &group_id);
    let owner_sk_opt = load_owner_secret_key_opt(keychain, group_id)?;
    let stored_opener = load_door_secret(keychain, door_id)
        .ok()
        .flatten()
        .and_then(|s| DoorOpenPayload::from_canonical_cbor(&s.door_open_payload_cbor).ok())
        .map(|p| p.opener_pubkey);
    Ok(match (stored_opener, owner_sk_opt) {
        (Some(op), Some(sk_o)) if sk_o.public_key() == op => sk_o,
        (Some(op), _) if sk_member.public_key() == op => sk_member,
        (_, Some(sk_o)) => sk_o,
        (_, None) => sk_member,
    })
}

fn is_door_closed_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("404")
        || msg.contains("not found")
        || msg.contains("closed")
        || msg.contains("expired")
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
    event_rx: mpsc::UnboundedReceiver<DoorEvent>,
    pending_drops: Arc<Mutex<HashMap<String, (VerifiedPoboxDrop, usize)>>>,
    dismissed_knocks: Arc<Mutex<HashSet<String>>>,
}

/// Live Unified PO Box [`DoorController`] backing `o`, `c`, and live knock arrival in
/// `hogman vt100`.
#[derive(Debug)]
pub struct PoboxDoorController {
    state_dir: PathBuf,
    allow_insecure_http: bool,
    poll_interval: Duration,
    active: Option<ActivePoboxSession>,
    pending_events: VecDeque<DoorEvent>,
}

impl PoboxDoorController {
    /// Creates a new [`PoboxDoorController`] bound to `state_dir`.
    pub fn new(state_dir: PathBuf, allow_insecure_http: bool) -> Self {
        Self {
            state_dir,
            allow_insecure_http,
            poll_interval: DOOR_POLL_INTERVAL,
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
        sess.poll_task.abort();
        Some(sess)
    }
}

impl Drop for PoboxDoorController {
    fn drop(&mut self) {
        if let Some(sess) = self.active.take() {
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
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        let pen = pen_slug.to_owned();
        Box::pin(async move {
            let mut store = ClientStore::open(self.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))?;
            let _ = sweep_expired_doors(&store, &keychain)?;

            // Enforce protocol max_drops rules: non-owners open `AddOwnDevice` doors locked to 1;
            // owners open `JoinPen` doors strictly within `1..=POBOX_MAX_DROPS_LIMIT` (1..=10).
            let rec = resolve_pen(&store, &pen)?.clone();
            let is_local_owner = load_owner_secret_key_opt(&keychain, rec.group_id)?
                .is_some_and(|sk| sk.public_key() == rec.pk_owner);
            let effective_max_drops = if is_local_owner {
                validate_max_drops(max_drops.clamp(1, POBOX_MAX_DROPS_LIMIT))?
            } else {
                1
            };

            let opened = open_pobox_door(
                &mut store,
                &keychain,
                &pen,
                ttl_secs,
                effective_max_drops,
                self.allow_insecure_http,
            )
            .await?;

            if let Some(prev) = self.stop_active_poller() {
                self.pending_events.push_back(DoorEvent::Log(
                    LogLevel::Info,
                    format!(
                        "Previous door {} for '{}' remains open on registry until expiry (close with `hogman close --pen {}`).",
                        prev.door_id_hex,
                        sanitize_single_line(&prev.pen_slug),
                        sanitize_single_line(&prev.pen_slug),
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

            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let pending_drops = Arc::new(Mutex::new(HashMap::new()));
            let dismissed_knocks = Arc::new(Mutex::new(HashSet::new()));

            let poll_task = spawn_door_poller(DoorPollerArgs {
                state_dir: self.state_dir.clone(),
                allow_insecure_http: self.allow_insecure_http,
                poll_interval: self.poll_interval,
                group_id: opened.group_id,
                pen_slug: opened.pen_slug.clone(),
                door_id: opened.door_id,
                door_id_hex: door_id_hex.clone(),
                door_key_display: (*opened.door_key).clone(),
                door_kind: opened.door_kind,
                expires_at_unix: opened.expires_at_unix,
                max_drops: opened.max_drops,
                event_tx,
                pending_drops: Arc::clone(&pending_drops),
                dismissed_knocks: Arc::clone(&dismissed_knocks),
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
            });

            Ok(view)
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
            let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))?;
            let _ = sweep_expired_doors(&store, &keychain)?;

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
                let sk_opener = resolve_door_opener_key(&keychain, rec.group_id, target_door_id)?;
                let closed = close_pobox_door(
                    &mut store,
                    &keychain,
                    &client,
                    &sk_opener,
                    &rec.group_id,
                    target_door_id,
                )
                .await?;
                any_closed |= closed;
                if self
                    .active
                    .as_ref()
                    .is_some_and(|s| s.door_id == *target_door_id)
                {
                    let _ = self.stop_active_poller();
                }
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
                DoorKnockDecision::Decline { knock_id } => {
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
                    Ok(DoorKnockResolution::Declined)
                }
                DoorKnockDecision::Approve {
                    knock_id,
                    confirm_server,
                    confirm_owner_handle,
                } => {
                    let (drop, total_raw_drops, group_id, door_id, door_kind, max_drops, pen_slug) = {
                        let Some(ref sess) = self.active else {
                            bail!("no active PO Box door is open");
                        };
                        let (drop, total_raw_drops) = sess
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
                            total_raw_drops,
                            sess.group_id,
                            sess.door_id,
                            sess.door_kind,
                            sess.max_drops,
                            sess.pen_slug.clone(),
                        )
                    };

                    let mut store = ClientStore::open(self.state_dir.clone())?;
                    let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))?;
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
                            let sk_owner = load_owner_secret_key_opt(&keychain, group_id)?
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "owner signing key not found for pen '{pen_slug}'"
                                    )
                                })?;
                            let approved = approve_pobox_join_drop(
                                &mut store,
                                &keychain,
                                &client,
                                &sk_owner,
                                &drop,
                                true,
                                confirm_server.as_deref(),
                                None,
                                confirm_owner_handle,
                                false,
                                false,
                            )
                            .await?;

                            let remaining_pending = if let Some(ref sess) = self.active {
                                sess.dismissed_knocks
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(knock_id.clone());
                                let mut pending_guard =
                                    sess.pending_drops.lock().unwrap_or_else(|e| e.into_inner());
                                pending_guard.remove(&knock_id);
                                pending_guard.len()
                            } else {
                                0
                            };

                            let mut door_closed = false;
                            if max_drops == 1
                                || (total_raw_drops >= usize::from(max_drops)
                                    && remaining_pending == 0)
                            {
                                let _ = close_pobox_door(
                                    &mut store, &keychain, &client, &sk_owner, &group_id, &door_id,
                                )
                                .await;
                                let _ = self.stop_active_poller();
                                door_closed = true;
                            }

                            Ok(DoorKnockResolution::ApprovedJoin {
                                pen_slug: approved.pen_slug,
                                handle: approved.handle,
                                device_name: approved.device_name,
                                is_host: approved.is_host,
                                entry_seq: approved.entry_seq,
                                door_closed,
                            })
                        }
                        DoorKind::AddOwnDevice => {
                            let master_seed = load_or_init_master_seed(&keychain)?;
                            let sk_member = derive_pen_transport_key(&master_seed, &group_id);
                            let forwarded = forward_device_add_to_owner(
                                &mut store, &keychain, &client, &sk_member, &drop, true,
                            )
                            .await?;
                            let _ = self.stop_active_poller();
                            Ok(DoorKnockResolution::ForwardedDeviceAdd {
                                pen_slug,
                                device_name: forwarded.device_name,
                                door_closed: forwarded.door_closed,
                            })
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
    group_id: GroupId,
    pen_slug: String,
    door_id: [u8; POBOX_ID_LEN],
    door_id_hex: String,
    door_key_display: String,
    door_kind: DoorKind,
    expires_at_unix: i64,
    max_drops: u8,
    event_tx: mpsc::UnboundedSender<DoorEvent>,
    pending_drops: Arc<Mutex<HashMap<String, (VerifiedPoboxDrop, usize)>>>,
    dismissed_knocks: Arc<Mutex<HashSet<String>>>,
}

fn spawn_door_poller(args: DoorPollerArgs) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(args.poll_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;

        let mut last_view: Option<ActiveDoorView> = None;
        let mut last_error: Option<String> = None;

        loop {
            ticker.tick().await;
            let now_unix = unix_now_secs();
            if now_unix >= args.expires_at_unix {
                let _ = args
                    .event_tx
                    .send(DoorEvent::Closed("PO Box door expired.".to_owned()));
                break;
            }

            let poll_res = poll_door_once(&args, now_unix).await;
            match poll_res {
                Ok(Some(view)) => {
                    last_error = None;
                    if last_view.as_ref() != Some(&view) {
                        last_view = Some(view.clone());
                        if args.event_tx.send(DoorEvent::Updated(view)).is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => {
                    let _ = args.event_tx.send(DoorEvent::Closed(
                        "PO Box door closed or expired remotely.".to_owned(),
                    ));
                    break;
                }
                Err(err) => {
                    let clean = sanitize_single_line(&err.to_string());
                    if last_error.as_deref() != Some(clean.as_str()) {
                        last_error = Some(clean.clone());
                        let _ = args.event_tx.send(DoorEvent::Log(
                            LogLevel::Warn,
                            format!("Door poll failed (retrying): {clean}"),
                        ));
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
    let keychain = LocalFileKeychain::open(args.state_dir.join("keys"))?;
    let Some(rec) = store.get_pen(&args.group_id).cloned() else {
        return Ok(None);
    };
    if load_door_secret(&keychain, &args.door_id)?.is_none() {
        return Ok(None);
    }
    let client = RegistryClient::for_state_dir(
        &args.state_dir,
        rec.registry_url.clone(),
        args.allow_insecure_http,
    )?;
    let sk_opener = resolve_door_opener_key(&keychain, args.group_id, &args.door_id)?;
    let batch =
        match fetch_and_verify_door_drops(&keychain, &client, &sk_opener, &args.door_id).await {
            Ok(b) => b,
            Err(err) if is_door_closed_error(&err) => return Ok(None),
            Err(err) => return Err(err),
        };

    if batch.drops.is_empty() {
        args.pending_drops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        return Ok(Some(ActiveDoorView {
            window_id_hex: args.door_id_hex.clone(),
            pen_slug: args.pen_slug.clone(),
            door_code: args.door_key_display.clone(),
            door_kind: args.door_kind,
            role_label: door_kind_label(args.door_kind).to_owned(),
            expires_label: format_remaining_ttl(args.expires_at_unix, now_unix),
            knocks_count: batch.total_raw_drops as u64,
            max_knocks: u64::from(args.max_drops),
            pending_knocks: Vec::new(),
        }));
    }

    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, &sk_opener, &args.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_opener).await?;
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
    let mut next_pending: HashMap<String, (VerifiedPoboxDrop, usize)> = HashMap::new();
    let mut pending_knocks: Vec<PendingDoorKnockView> = Vec::new();

    for drop in batch.drops {
        if drop.door_kind != args.door_kind {
            continue;
        }
        if drop.door_kind == DoorKind::AddOwnDevice && drop.knock.wants_host {
            continue;
        }
        if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
            continue;
        }
        if state.active_devices().contains_key(&drop.knock.pk_device) {
            continue;
        }
        let knock_id = drop.knock.pk_device.to_hex();
        if dismissed.contains(&knock_id) {
            continue;
        }
        let (display_handle, is_owner_handle_collision) = match args.door_kind {
            DoorKind::JoinPen => {
                let Ok(norm_handle) = normalize_member_handle(&drop.knock.handle) else {
                    continue;
                };
                let collision = owner_handle.as_deref() == Some(norm_handle.as_str());
                (drop.knock.handle.clone(), collision)
            }
            DoorKind::AddOwnDevice => (
                own_member_handle
                    .clone()
                    .unwrap_or_else(|| drop.knock.handle.clone()),
                false,
            ),
        };
        let warning = if is_owner_handle_collision {
            Some(
                "WARNING: knock uses the owner's handle; host/server role forced OFF (requires OWNER-HANDLE after SAS)."
                    .to_owned(),
            )
        } else if drop.knock.wants_host {
            Some("SERVER access requested (requires typing SERVER after 6-digit SAS).".to_owned())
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
        });
        next_pending.insert(knock_id, (drop, batch.total_raw_drops));
    }

    *args.pending_drops.lock().unwrap_or_else(|e| e.into_inner()) = next_pending;

    Ok(Some(ActiveDoorView {
        window_id_hex: args.door_id_hex.clone(),
        pen_slug: args.pen_slug.clone(),
        door_code: args.door_key_display.clone(),
        door_kind: args.door_kind,
        role_label: door_kind_label(args.door_kind).to_owned(),
        expires_label: format_remaining_ttl(args.expires_at_unix, now_unix),
        knocks_count: batch.total_raw_drops as u64,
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
    pub needs_backfill_only: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InspectedAddOwnDrop {
    pub door_id_hex: String,
    pub knock_id: String,
    pub handle: String,
    pub drop: VerifiedPoboxDrop,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingApprovalsSnapshot {
    pub pen_slug: String,
    pub join_drops: Vec<InspectedJoinDrop>,
    pub add_own_drops: Vec<InspectedAddOwnDrop>,
    pub owner_requests: Vec<VerifiedOwnerDeviceAdd>,
    pub auto_handled_notes: Vec<String>,
    pub invalid_owner_requests: usize,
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
                    from_live_door: false,
                });
            }
        }
        for d in self.add_own_drops {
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
) -> anyhow::Result<PendingApprovalsSnapshot> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
    let owner_sk_opt = load_owner_secret_key_opt(&keychain, rec.group_id)?;
    let sync_sk = owner_sk_opt.as_ref().unwrap_or(&sk_member);
    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, sync_sk, &rec.group_id).await?;
    let is_owner = owner_sk_opt
        .as_ref()
        .is_some_and(|sk| sk.public_key() == state.pk_owner());

    let mut hydrated =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), sync_sk).await?;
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
        let door_id_hex = hex::encode(door_id);
        let sk_opener = resolve_door_opener_key(&keychain, rec.group_id, &door_id)?;
        let batch =
            match fetch_and_verify_door_drops(&keychain, &client, &sk_opener, &door_id).await {
                Ok(b) => b,
                Err(err) if is_door_closed_error(&err) => continue,
                Err(err) => return Err(err),
            };

        for drop in batch.drops {
            if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                continue;
            }
            let knock_id = drop.knock.pk_device.to_hex();
            match drop.door_kind {
                DoorKind::JoinPen if is_owner => {
                    let Ok(norm_handle) = normalize_member_handle(&drop.knock.handle) else {
                        continue;
                    };
                    let is_owner_handle_collision =
                        owner_handle.as_deref() == Some(norm_handle.as_str());
                    if state.active_devices().contains_key(&drop.knock.pk_device) {
                        if hydrated
                            .snapshot
                            .members
                            .contains_key(&drop.knock.pk_device)
                        {
                            continue;
                        }
                        if auto_handle_recovery && !is_owner_handle_collision {
                            let sk_owner = owner_sk_opt.as_ref().expect("is_owner");
                            if let Ok(Some(_)) = backfill_join_drop_directory_if_missing(
                                &mut store,
                                &keychain,
                                &client,
                                sk_owner,
                                &state,
                                &mut hydrated,
                                &rec.device_pubkey,
                                &drop.knock.pk_device,
                                norm_handle.clone(),
                                drop.knock.device_name.clone(),
                                false,
                            )
                            .await
                            {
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
                            needs_backfill_only: true,
                        });
                    } else {
                        join_drops.push(InspectedJoinDrop {
                            door_id_hex: door_id_hex.clone(),
                            knock_id,
                            drop,
                            is_owner_handle_collision,
                            needs_backfill_only: false,
                        });
                    }
                }
                DoorKind::AddOwnDevice if !is_owner => {
                    if drop.knock.wants_host {
                        auto_handled_notes.push(format!(
                            "Rejected AddOwnDevice drop for '{}': server/host role is forbidden.",
                            sanitize_single_line(&drop.knock.device_name)
                        ));
                        continue;
                    }
                    if state.active_devices().contains_key(&drop.knock.pk_device) {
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
                    });
                }
                _ => {}
            }
        }
    }

    let mut owner_requests = Vec::new();
    let mut invalid_owner_requests = 0usize;
    if is_owner && let Some(ref sk_owner) = owner_sk_opt {
        let req_batch =
            list_pobox_owner_requests(&mut store, &keychain, &client, sk_owner, &rec.group_id)
                .await?;
        invalid_owner_requests = req_batch.invalid_count;
        for req in req_batch.requests {
            if req.already_active || req.already_revoked {
                if auto_handle_recovery {
                    let action =
                        process_pobox_owner_request(&mut store, &keychain, &client, sk_owner, &req)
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
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_pobox_join_approval(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    confirm_server: Option<&str>,
    confirm_owner_handle: bool,
) -> anyhow::Result<(PoboxApprovedDevice, bool)> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key_opt(&keychain, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&keychain, &client, &sk_owner, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::JoinPen && d.knock.pk_device.to_hex() == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;

    let approved = approve_pobox_join_drop(
        &mut store,
        &keychain,
        &client,
        &sk_owner,
        drop,
        true,
        confirm_server,
        None,
        confirm_owner_handle,
        false,
        false,
    )
    .await?;

    let mut door_closed = false;
    let should_auto_close = if batch.max_drops == 1 {
        true
    } else if batch.total_raw_drops >= usize::from(batch.max_drops) {
        let (state_after, _) =
            sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                .await?;
        let remaining_unapproved = batch.drops.iter().any(|d| {
            d.door_kind == DoorKind::JoinPen
                && d.knock.pk_device != drop.knock.pk_device
                && !state_after
                    .active_devices()
                    .contains_key(&d.knock.pk_device)
                && !state_after.revoked_pubkeys().contains(&d.knock.pk_device)
        });
        !remaining_unapproved
    } else {
        false
    };
    if should_auto_close {
        let _ = close_pobox_door(
            &mut store,
            &keychain,
            &client,
            &sk_owner,
            &rec.group_id,
            &door_id,
        )
        .await;
        door_closed = true;
    }

    Ok((approved, door_closed))
}

pub(crate) async fn commit_pobox_join_backfill(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    confirm_owner_handle: bool,
) -> anyhow::Result<Option<(String, String, u64)>> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key_opt(&keychain, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&keychain, &client, &sk_owner, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::JoinPen && d.knock.pk_device.to_hex() == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;
    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id).await?;
    let mut hydrated =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_owner).await?;
    let norm_handle = normalize_member_handle(&drop.knock.handle)?;
    let res = backfill_join_drop_directory_if_missing(
        &mut store,
        &keychain,
        &client,
        &sk_owner,
        &state,
        &mut hydrated,
        &rec.device_pubkey,
        &drop.knock.pk_device,
        norm_handle.clone(),
        drop.knock.device_name.clone(),
        confirm_owner_handle,
    )
    .await?;
    Ok(res.map(|dir_seq| (norm_handle, drop.knock.device_name.clone(), dir_seq)))
}

pub(crate) async fn commit_pobox_add_own_forward(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
) -> anyhow::Result<ForwardedDeviceAdd> {
    let door_id = parse_door_id_hex(door_id_hex)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let batch = fetch_and_verify_door_drops(&keychain, &client, &sk_member, &door_id).await?;
    let drop = batch
        .drops
        .iter()
        .find(|d| d.door_kind == DoorKind::AddOwnDevice && d.knock.pk_device.to_hex() == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;
    forward_device_add_to_owner(&mut store, &keychain, &client, &sk_member, drop, true).await
}

pub(crate) async fn commit_pobox_owner_device_add(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    msg_id_hex: &str,
) -> anyhow::Result<OwnerRequestAction> {
    let msg_id_bytes =
        hex::decode(msg_id_hex.trim()).with_context(|| format!("invalid msg_id '{msg_id_hex}'"))?;
    let msg_id: [u8; POBOX_ID_LEN] = msg_id_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("msg_id must be 16 bytes (32 hex chars)"))?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key_opt(&keychain, rec.group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let req_batch =
        list_pobox_owner_requests(&mut store, &keychain, &client, &sk_owner, &rec.group_id).await?;
    let req = req_batch
        .requests
        .iter()
        .find(|r| r.msg_id == msg_id)
        .ok_or_else(|| {
            anyhow::anyhow!("owner device-add request {msg_id_hex} is no longer pending")
        })?;
    process_pobox_owner_request(&mut store, &keychain, &client, &sk_owner, req).await
}
