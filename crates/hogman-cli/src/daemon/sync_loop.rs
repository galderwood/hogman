//! Signed Server-Sent Events (SSE) `/v2/pens/{group_id}/watch?since_seq={head_seq}`
//! listener with bounded line/event framing, clean cancellation, and exponential backoff.
//!
//! Whenever the registry pushes `event: log_entry`, `event: directory_updated`,
//! `event: host_shares`, or `event: resync`, this listener immediately wakes the per-pen
//! reconciliation loop via [`tokio::sync::Notify`].

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::header;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{Ed25519SecretKey, GroupId, derive_pen_transport_key};

use crate::ops;
use crate::registry_client::{
    HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, RegistryClient,
    RegistrySseEvent, canonical_request_auth_message, normalized_url_authority,
};
use crate::state::{
    ClientStore, LocalFileKeychain, sweep_expired_door_keys, validate_control_plane_url,
};

/// Hard upper bound on any single SSE line or event payload read from `/watch` (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Parsed SSE frame emitted by [`SseLineParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Bounded streaming SSE parser enforcing a hard `max_bytes` line/payload limit.
#[derive(Debug, Clone)]
pub struct SseLineParser {
    line_buf: Vec<u8>,
    event: Option<String>,
    data: String,
    max_bytes: usize,
}

impl Default for SseLineParser {
    fn default() -> Self {
        Self::new(MAX_SSE_FRAME_BYTES)
    }
}

impl SseLineParser {
    /// Creates a new bounded SSE parser.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event: None,
            data: String::new(),
            max_bytes: max_bytes.max(128),
        }
    }

    /// Feeds incoming bytes and returns all complete [`SseEvent`]s separated by blank lines.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, String> {
        let mut out = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if let Some(ev) = self.process_line()? {
                    out.push(ev);
                }
            } else {
                if self.line_buf.len() >= self.max_bytes {
                    return Err(format!(
                        "SSE line exceeded maximum {} byte limit",
                        self.max_bytes
                    ));
                }
                self.line_buf.push(b);
            }
        }
        Ok(out)
    }

    /// Flushes any trailing line/event on clean EOF.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>, String> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty()
            && let Some(ev) = self.process_line()?
        {
            out.push(ev);
        }
        if let Some(ev) = self.flush_event() {
            out.push(ev);
        }
        Ok(out)
    }

    fn process_line(&mut self) -> Result<Option<SseEvent>, String> {
        if self.line_buf.last() == Some(&b'\r') {
            self.line_buf.pop();
        }
        let line = match std::str::from_utf8(&self.line_buf) {
            Ok(s) => s,
            Err(err) => {
                self.line_buf.clear();
                return Err(format!("invalid UTF-8 in SSE line: {err}"));
            }
        };
        let dispatched = if line.is_empty() {
            self.flush_event()
        } else if line.starts_with(':') {
            None
        } else if let Some(ev_name) = line.strip_prefix("event:") {
            self.event = Some(ev_name.trim().to_owned());
            None
        } else if let Some(raw_data) = line.strip_prefix("data:") {
            let piece = raw_data.strip_prefix(' ').unwrap_or(raw_data);
            let extra = if self.data.is_empty() {
                piece.len()
            } else {
                piece.len().saturating_add(1)
            };
            if self.data.len().saturating_add(extra) > self.max_bytes {
                self.line_buf.clear();
                return Err(format!(
                    "SSE data payload exceeded maximum {} byte limit",
                    self.max_bytes
                ));
            }
            if !self.data.is_empty() {
                self.data.push('\n');
            }
            self.data.push_str(piece);
            None
        } else {
            None
        };
        self.line_buf.clear();
        Ok(dispatched)
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.event.is_none() && self.data.is_empty() {
            return None;
        }
        Some(SseEvent {
            event: self.event.take(),
            data: std::mem::take(&mut self.data),
        })
    }
}

/// Configuration for one pen's signed SSE `/watch` listener task.
pub(super) struct PenSseWatchParams {
    pub group_id: GroupId,
    pub registry_url: Url,
    pub proxy: Option<Url>,
    pub sk_transport: Ed25519SecretKey,
    pub head_seq: Arc<AtomicU64>,
    pub sync_notify: Arc<Notify>,
    pub allow_insecure_http: bool,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub cancel: CancellationToken,
}

/// Validates a registry base URL for SSE watch, enforcing the control-plane scheme/host
/// policy and rejecting any query string or fragment (matching `RegistryClient::new`).
pub(super) fn validate_sse_registry_url(
    registry_url: &Url,
    allow_insecure_http: bool,
) -> Result<(), String> {
    validate_control_plane_url("registry", registry_url, allow_insecure_http)
        .map_err(|err| err.to_string())?;
    if registry_url.query().is_some() || registry_url.fragment().is_some() {
        return Err("registry base URL must not include query string or fragment".to_owned());
    }
    Ok(())
}

const POBOX_WAKE_DIRECT: u8 = 0b01;
const POBOX_WAKE_SHOUT: u8 = 0b10;

/// PO Box lane wakeup classified from a signed SSE frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PoboxWake {
    Direct,
    Shout,
    Both,
}

impl PoboxWake {
    const fn bits(self) -> u8 {
        match self {
            Self::Direct => POBOX_WAKE_DIRECT,
            Self::Shout => POBOX_WAKE_SHOUT,
            Self::Both => POBOX_WAKE_DIRECT | POBOX_WAKE_SHOUT,
        }
    }
}

/// Parses `pobox_direct`, `pobox_shout`, and `pobox_resync` SSE events and verifies
/// `event.group_id == expected_group_id`. Returns `None` for non-messaging or mismatched events.
pub(super) fn classify_pobox_wake(ev: &SseEvent, expected_group_id: &GroupId) -> Option<PoboxWake> {
    let parsed = match RegistrySseEvent::parse(ev.event.as_deref(), &ev.data) {
        Ok(Some(p)) => p,
        Ok(None) => return None,
        Err(err) => {
            warn!(%err, "ignoring malformed PO Box SSE wake event");
            return None;
        }
    };
    if parsed.group_id() != *expected_group_id {
        warn!(
            expected = %expected_group_id.to_hex(),
            actual = %parsed.group_id().to_hex(),
            "ignoring PO Box SSE wake event with mismatched group_id"
        );
        return None;
    }
    match parsed {
        RegistrySseEvent::PoboxDirect { .. } => Some(PoboxWake::Direct),
        RegistrySseEvent::PoboxShout { .. } => Some(PoboxWake::Shout),
        RegistrySseEvent::PoboxResync { .. } => Some(PoboxWake::Both),
        RegistrySseEvent::PoboxDoorDrop { .. } | RegistrySseEvent::PoboxOwner { .. } => None,
    }
}

/// Best-effort startup sweep deleting expired ephemeral `DoorHybridKem` keychain slots.
/// Never panics or crashes the daemon on error.
#[allow(dead_code)]
pub(super) fn sweep_expired_door_keys_on_startup(state_dir: &std::path::Path, now_unix: i64) {
    let store = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            warn!(%err, "daemon startup door-key sweep: failed opening ClientStore");
            return;
        }
    };
    let keychain = match LocalFileKeychain::open(state_dir.join("keys")) {
        Ok(kc) => kc,
        Err(err) => {
            warn!(%err, "daemon startup door-key sweep: failed opening LocalFileKeychain");
            return;
        }
    };
    match sweep_expired_door_keys(&store, &keychain, now_unix) {
        Ok(0) => {}
        Ok(swept) => debug!(swept, "daemon startup swept expired PO Box door keys"),
        Err(err) => warn!(%err, "daemon startup door-key sweep failed"),
    }
}

/// Best-effort handler for coalesced PO Box SSE wakeups (`pobox_direct`, `pobox_shout`,
/// `pobox_resync`). Runs independently of Layer-0 sync and never stalls it.
pub(super) async fn handle_pobox_wake(
    state_dir: &std::path::Path,
    group_id: &GroupId,
    registry_url: &Url,
    allow_insecure_http: bool,
    wake: PoboxWake,
) {
    let mut store = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            warn!(group_id = %group_id.to_hex(), %err, "PO Box wake failed opening ClientStore");
            return;
        }
    };
    let keychain = match LocalFileKeychain::open(state_dir.join("keys")) {
        Ok(kc) => kc,
        Err(err) => {
            warn!(group_id = %group_id.to_hex(), %err, "PO Box wake failed opening LocalFileKeychain");
            return;
        }
    };
    match store.load_pen_authority_log_readonly(group_id) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(err) => {
            warn!(group_id = %group_id.to_hex(), %err, "PO Box wake failed loading authority log");
            return;
        }
    }
    let master_seed = match ops::load_master_seed_readonly(&keychain) {
        Ok(s) => s,
        Err(err) => {
            warn!(group_id = %group_id.to_hex(), %err, "PO Box wake missing master seed");
            return;
        }
    };
    let client = match RegistryClient::for_state_dir(
        store.root_dir(),
        registry_url.clone(),
        allow_insecure_http,
    ) {
        Ok(c) => c,
        Err(err) => {
            warn!(group_id = %group_id.to_hex(), %err, "PO Box wake failed constructing RegistryClient");
            return;
        }
    };
    let sk_device = derive_pen_transport_key(&master_seed, group_id);
    // Sync Layer-0 authority state before reading direct mail or shouts (fail closed on error).
    let (mut state, _meta) = match ops::sync_authority_state_from_registry(
        &mut store, &client, &sk_device, group_id,
    )
    .await
    {
        Ok(synced) => synced,
        Err(err) => {
            warn!(group_id = %group_id.to_hex(), %err, "PO Box wake failed syncing Layer-0 state; failing closed");
            return;
        }
    };
    let now_unix = ops::unix_now_secs();
    let bits = wake.bits();

    if (bits & POBOX_WAKE_DIRECT) != 0 {
        match ops::load_device_hybrid_kem(&keychain, *group_id) {
            Ok(device_kp) => {
                if let Err(err) = ops::pobox::sync_direct_inbox(
                    &client, &store, &state, &sk_device, &device_kp, now_unix,
                )
                .await
                {
                    warn!(group_id = %group_id.to_hex(), %err, "PO Box direct inbox sync failed");
                }
            }
            Err(err) => {
                warn!(group_id = %group_id.to_hex(), %err, "PO Box wake missing device hybrid KEM");
            }
        }
    }

    if (bits & POBOX_WAKE_SHOUT) != 0 {
        match ops::load_verified_pen_gmk(&keychain, &state) {
            Ok(gmk) => {
                match ops::pobox::sync_shouts(&client, &store, &state, &gmk, &sk_device, now_unix)
                    .await
                {
                    Ok(out) if out.needs_layer0_resync => {
                        match ops::sync_authority_state_from_registry(
                            &mut store, &client, &sk_device, group_id,
                        )
                        .await
                        {
                            Ok((resynced_state, _meta)) => {
                                state = resynced_state;
                                match ops::load_verified_pen_gmk(&keychain, &state) {
                                    Ok(new_gmk) => {
                                        if let Err(err) = ops::pobox::sync_shouts_with_options(
                                            &client,
                                            &store,
                                            &state,
                                            &new_gmk,
                                            &sk_device,
                                            now_unix,
                                            &out.future_epoch_seqs,
                                        )
                                        .await
                                        {
                                            warn!(group_id = %group_id.to_hex(), %err, "PO Box shout retry sync failed after Layer-0 resync");
                                        }
                                    }
                                    Err(err) => {
                                        warn!(group_id = %group_id.to_hex(), %err, "PO Box wake failed reloading verified GMK after Layer-0 resync");
                                    }
                                }
                            }
                            Err(err) => {
                                warn!(group_id = %group_id.to_hex(), %err, "PO Box wake Layer-0 resync failed for future-epoch shout");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(group_id = %group_id.to_hex(), %err, "PO Box shout sync failed");
                    }
                }
            }
            Err(err) => {
                warn!(group_id = %group_id.to_hex(), %err, "PO Box wake missing verified GMK");
            }
        }
    }
}

fn spawn_pobox_wake_worker(
    state_dir: PathBuf,
    group_id: GroupId,
    registry_url: Url,
    allow_insecure_http: bool,
    pending_bits: Arc<AtomicU8>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = notify.notified() => {}
            }
            loop {
                if cancel.is_cancelled() {
                    return;
                }
                let bits = pending_bits.swap(0, Ordering::AcqRel);
                if bits == 0 {
                    break;
                }
                let wake = match (
                    (bits & POBOX_WAKE_DIRECT) != 0,
                    (bits & POBOX_WAKE_SHOUT) != 0,
                ) {
                    (true, true) => PoboxWake::Both,
                    (true, false) => PoboxWake::Direct,
                    (false, true) => PoboxWake::Shout,
                    (false, false) => continue,
                };
                handle_pobox_wake(
                    &state_dir,
                    &group_id,
                    &registry_url,
                    allow_insecure_http,
                    wake,
                )
                .await;
            }
        }
    })
}

/// Spawns a signed SSE `/v2/pens/{group_id}/watch?since_seq={head_seq}` background listener
/// that wakes `sync_notify` whenever `log_entry`, `directory_updated`, `host_shares`, or `resync` arrives.
#[cfg(test)]
pub(super) fn spawn_pen_sse_watcher(params: PenSseWatchParams) -> JoinHandle<()> {
    spawn_pen_sse_watcher_inner(params, None)
}

/// Variant of [`spawn_pen_sse_watcher`] that also sweeps expired door keys on startup and
/// dispatches coalesced `pobox_direct`, `pobox_shout`, and `pobox_resync` wakeups.
pub(super) fn spawn_pen_sse_watcher_with_pobox(
    params: PenSseWatchParams,
    state_dir: PathBuf,
) -> JoinHandle<()> {
    spawn_pen_sse_watcher_inner(params, Some(state_dir))
}

fn spawn_pen_sse_watcher_inner(
    params: PenSseWatchParams,
    pobox_state_dir: Option<PathBuf>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Some(ref state_dir) = pobox_state_dir {
            sweep_expired_door_keys_on_startup(state_dir, ops::unix_now_secs());
        }

        if let Err(err) =
            validate_sse_registry_url(&params.registry_url, params.allow_insecure_http)
        {
            warn!(%err, "refusing to start daemon SSE watch with invalid registry URL");
            return;
        }
        let authority = match normalized_url_authority(&params.registry_url) {
            Ok(a) => a,
            Err(err) => {
                warn!(%err, "daemon SSE watch missing registry URL authority");
                return;
            }
        };
        let builder = reqwest::Client::builder()
            .https_only(!params.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10));
        let builder = match crate::config::apply_proxy_for_upstream(
            builder,
            &params.registry_url,
            params.proxy.as_ref(),
        ) {
            Ok(b) => b,
            Err(err) => {
                warn!(%err, "failed configuring proxy for daemon SSE watch");
                return;
            }
        };
        let http = match builder.build() {
            Ok(c) => c,
            Err(err) => {
                warn!(%err, "failed creating HTTP client for daemon SSE watch");
                return;
            }
        };

        let pobox_bits = Arc::new(AtomicU8::new(0));
        let pobox_notify = Arc::new(Notify::new());
        let _pobox_worker = pobox_state_dir.as_ref().map(|state_dir| {
            spawn_pobox_wake_worker(
                state_dir.clone(),
                params.group_id,
                params.registry_url.clone(),
                params.allow_insecure_http,
                Arc::clone(&pobox_bits),
                Arc::clone(&pobox_notify),
                params.cancel.clone(),
            )
        });

        let dispatch_event = |ev: &SseEvent| {
            if should_wake_sync(ev) {
                params.sync_notify.notify_one();
            } else if let Some(wake) = classify_pobox_wake(ev, &params.group_id) {
                if pobox_state_dir.is_some() {
                    pobox_bits.fetch_or(wake.bits(), Ordering::Release);
                    pobox_notify.notify_one();
                } else {
                    debug!(
                        group_id = %params.group_id.to_hex(),
                        ?wake,
                        "received PO Box SSE wake without state_dir configured"
                    );
                }
            }
        };

        let base_prefix = params.registry_url.path().trim_end_matches('/').to_owned();
        let base_trimmed = params
            .registry_url
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let group_hex = params.group_id.to_hex();
        let min_backoff = params.initial_backoff.max(Duration::from_millis(100));
        let max_backoff = params.max_backoff.max(min_backoff);
        let mut backoff = min_backoff;

        loop {
            if params.cancel.is_cancelled() {
                break;
            }

            let since_seq = params.head_seq.load(Ordering::Acquire);
            let rel_path_and_query = format!("/v2/pens/{group_hex}/watch?since_seq={since_seq}");
            let full_path_and_query = format!("{base_prefix}{rel_path_and_query}");
            let url = format!("{base_trimmed}{rel_path_and_query}");

            let req = match build_signed_sse_request(
                &http,
                &url,
                &authority,
                &full_path_and_query,
                &params.sk_transport,
            ) {
                Ok(r) => r,
                Err(err) => {
                    warn!(%err, "failed signing daemon SSE watch request");
                    break;
                }
            };

            let resp = tokio::select! {
                biased;
                _ = params.cancel.cancelled() => break,
                res = req.send() => res,
            };

            match resp {
                Ok(mut r) if r.status().is_success() => {
                    backoff = min_backoff;
                    let mut parser = SseLineParser::new(MAX_SSE_FRAME_BYTES);
                    loop {
                        let next_chunk = tokio::select! {
                            biased;
                            _ = params.cancel.cancelled() => return,
                            chunk = r.chunk() => chunk,
                        };
                        match next_chunk {
                            Ok(Some(bytes)) => match parser.push_bytes(&bytes) {
                                Ok(events) => {
                                    for ev in events {
                                        dispatch_event(&ev);
                                    }
                                }
                                Err(err) => {
                                    warn!(%err, group_id = %group_hex, "daemon SSE frame failed validation; reconnecting");
                                    break;
                                }
                            },
                            Ok(None) => {
                                if let Ok(events) = parser.finish() {
                                    for ev in events {
                                        dispatch_event(&ev);
                                    }
                                }
                                // Clean EOF (e.g. server restart or auth change): nudge sync once.
                                params.sync_notify.notify_one();
                                break;
                            }
                            Err(err) => {
                                debug!(%err, group_id = %group_hex, "daemon SSE read error; reconnecting");
                                break;
                            }
                        }
                    }
                }
                Ok(r) => {
                    let status = r.status();
                    debug!(%status, group_id = %group_hex, "daemon SSE watch returned non-2xx; backing off");
                    if status == http::StatusCode::FORBIDDEN {
                        params.sync_notify.notify_one();
                    }
                }
                Err(err) => {
                    debug!(%err, group_id = %group_hex, "daemon SSE watch unreachable; continuing offline");
                }
            }

            tokio::select! {
                biased;
                _ = params.cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(max_backoff);
        }
    })
}

pub(super) fn should_wake_sync(ev: &SseEvent) -> bool {
    matches!(
        ev.event.as_deref(),
        None | Some("log_entry") | Some("directory_updated") | Some("host_shares") | Some("resync")
    )
}

fn build_signed_sse_request(
    http: &reqwest::Client,
    url: &str,
    authority: &str,
    path_and_query: &str,
    sk: &Ed25519SecretKey,
) -> Result<reqwest::RequestBuilder, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "OS CSPRNG failed generating SSE nonce".to_owned())?;
    let nonce_hex = hex::encode(nonce);
    let msg = canonical_request_auth_message(authority, "GET", path_and_query, ts, &nonce_hex, &[]);
    let sig = sk.sign(&msg);
    Ok(http
        .get(url)
        .header(header::HOST, authority)
        .header(header::ACCEPT, "text/event-stream")
        .header(HEADER_PUBKEY, sk.public_key().to_hex())
        .header(HEADER_TIMESTAMP, ts.to_string())
        .header(HEADER_NONCE, nonce_hex)
        .header(HEADER_SIGNATURE, hex::encode(sig.as_bytes())))
}

#[cfg(test)]
mod pobox_tests {
    use super::*;
    use crate::state::{StoredDoorSecret, list_door_index, load_door_secret, save_door_secret};

    #[test]
    fn classify_pobox_wake_routes_messaging_events_and_checks_group_id() {
        let gid = GroupId::generate().unwrap();
        let other_gid = GroupId::generate().unwrap();
        let data = serde_json::json!({ "group_id": gid.to_hex() }).to_string();
        let other_data = serde_json::json!({ "group_id": other_gid.to_hex() }).to_string();

        let mk = |name: &str, d: &str| SseEvent {
            event: Some(name.to_owned()),
            data: d.to_owned(),
        };

        assert_eq!(
            classify_pobox_wake(&mk("pobox_direct", &data), &gid),
            Some(PoboxWake::Direct)
        );
        assert_eq!(
            classify_pobox_wake(&mk("pobox_shout", &data), &gid),
            Some(PoboxWake::Shout)
        );
        assert_eq!(
            classify_pobox_wake(&mk("pobox_resync", &data), &gid),
            Some(PoboxWake::Both)
        );
        // Door drops and owner-lane events are handled separately, not by member inbox sync.
        assert_eq!(
            classify_pobox_wake(&mk("pobox_door_drop", &data), &gid),
            None
        );
        assert_eq!(classify_pobox_wake(&mk("pobox_owner", &data), &gid), None);
        // Mismatched group_id and malformed JSON are ignored fail-closed.
        assert_eq!(
            classify_pobox_wake(&mk("pobox_direct", &other_data), &gid),
            None
        );
        assert_eq!(
            classify_pobox_wake(&mk("pobox_shout", "not-json"), &gid),
            None
        );
        // PO Box events must not spuriously trigger Layer-0 sync.
        assert!(!should_wake_sync(&mk("pobox_direct", &data)));
        assert!(!should_wake_sync(&mk("pobox_shout", &data)));
        assert!(!should_wake_sync(&mk("pobox_resync", &data)));
    }

    #[test]
    fn sweep_expired_door_keys_on_startup_clears_only_expired_slots() {
        let mut rnd = [0u8; 6];
        SystemRandom::new().fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("hm-daemon-sweep-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = ClientStore::open(dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(dir.join("keys")).unwrap();
        let gid = GroupId::generate().unwrap();

        let expired = StoredDoorSecret {
            door_id: [0x11; 16],
            group_id: gid,
            door_dk: vec![0xaa; 32],
            door_secret: hogman_dag::pobox::DoorSecret::from_bytes([0xbb; 16]),
            expires_at_unix: 100,
            door_open_payload_cbor: vec![1, 2],
        };
        let live = StoredDoorSecret {
            door_id: [0x22; 16],
            group_id: gid,
            door_dk: vec![0xcc; 32],
            door_secret: hogman_dag::pobox::DoorSecret::from_bytes([0xdd; 16]),
            expires_at_unix: 500,
            door_open_payload_cbor: vec![3, 4],
        };
        save_door_secret(&store, &kc, &expired).unwrap();
        save_door_secret(&store, &kc, &live).unwrap();

        sweep_expired_door_keys_on_startup(&dir, 200);
        assert!(load_door_secret(&kc, &expired.door_id).unwrap().is_none());
        assert!(load_door_secret(&kc, &live.door_id).unwrap().is_some());
        assert_eq!(list_door_index(&store).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
