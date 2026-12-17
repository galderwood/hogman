//! Upgraded WebSocket session handshake, atomic 1-WS-per-peer registration/eviction,
//! and per-peer `RelayedStream` actor loop.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use http::HeaderValue;
use iroh_relay::protos::handshake;
use iroh_relay::protos::relay::{ClientToRelayMsg, RelayToClientMsg, Status};
use iroh_relay::server::Access;
use iroh_relay::server::streams::RelayedStream;
use iroh_relay::{MAX_PACKET_SIZE, PingTracker};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use super::framing::{HogmanWsStream, MAX_WS_FRAME_SIZE, RelayIo};
use super::quota::{
    AdmissionReject, AdmissionTicket, InFlightMode, RollingByteWindow, TcpConnGuards,
    TierRateLimits, TokenBucket,
};
use super::{ForwardedPacket, PeerHandle, RelayRouter};
use crate::{GroupId, PeerId, PlanTier, RelayError, Result};

/// Timeout for sending the V3 `authorize_if` allow/deny response frame.
const AUTHORIZE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

impl RelayRouter {
    /// Completes the V3 URL-bound handshake, authorizes against `ArcSwap` ACL + Free-pool
    /// reserve cap, atomically replaces any prior socket for `EndpointId`, and runs the
    /// `RelayedStream<HogmanWsStream<RelayIo>>` routing actor.
    pub async fn accept_upgraded(
        self: &Arc<Self>,
        io: RelayIo,
        client_auth_header: Option<HeaderValue>,
    ) -> Result<()> {
        self.accept_upgraded_with_guard(io, client_auth_header, None)
            .await
    }

    pub(super) async fn accept_upgraded_with_guard(
        self: &Arc<Self>,
        io: RelayIo,
        client_auth_header: Option<HeaderValue>,
        tcp_guards: Option<TcpConnGuards>,
    ) -> Result<()> {
        io.disable_nagle();
        let ws = tokio_websockets::ServerBuilder::new()
            .limits(tokio_websockets::Limits::default().max_payload_len(Some(MAX_WS_FRAME_SIZE)))
            .serve(io);
        let (mut ws_framed, last_rx_frame_bytes) = HogmanWsStream::new(ws);
        let control_rx_bytes = ws_framed.control_rx_bytes();

        // 1. V3 URL-bound Ed25519 challenge-response (or TLS exporter fast-path).
        let auth = tokio::time::timeout(
            self.config.establish_timeout,
            handshake::serverside_url_bound(
                &mut ws_framed,
                client_auth_header,
                &self.config.relay_urls,
            ),
        )
        .await
        .map_err(|_| RelayError::Config("handshake timed out".into()))?
        .map_err(|err| RelayError::Config(format!("V3 relay handshake failed: {err}")))?;

        let peer_id: PeerId = *auth.client_key.as_bytes();

        // 2 & 3. Atomically check ACL and admit capacity under per-peer lock + admission lock.
        let (acl, mut ticket) = match self.try_begin_admission(peer_id) {
            Ok(pair) => pair,
            Err(AdmissionReject::Unauthorized(deny_reason)) => {
                self.metrics
                    .auth_denied_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = tokio::time::timeout(
                    AUTHORIZE_RESPONSE_TIMEOUT,
                    auth.authorize_if(
                        Access::Deny {
                            reason: Some(deny_reason.to_owned()),
                        },
                        &mut ws_framed,
                    ),
                )
                .await;
                return Err(RelayError::UnauthorizedPeer);
            }
            Err(AdmissionReject::CapacityFull(reason)) => {
                // NEVER send `Access::Deny` on capacity exhaustion (`#4322 #2`); close with
                // RFC 6455 `1013 Try Again Later` so clients treat this as transient capacity.
                let _ = tokio::time::timeout(
                    AUTHORIZE_RESPONSE_TIMEOUT,
                    ws_framed.close_with_status(
                        tokio_websockets::CloseCode::SERVICE_OVERLOAD,
                        reason,
                    ),
                )
                .await;
                return Err(RelayError::CapacityFull(reason.to_owned()));
            }
        };

        // 4. Confirm authorization to the client (bounded by AUTHORIZE_RESPONSE_TIMEOUT).
        match tokio::time::timeout(
            AUTHORIZE_RESPONSE_TIMEOUT,
            auth.authorize_if(Access::Allow, &mut ws_framed),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                drop(ticket);
                return Err(RelayError::Config(format!(
                    "failed sending auth confirm: {err}"
                )));
            }
            Err(_) => {
                drop(ticket);
                return Err(RelayError::Config("auth confirm timed out".into()));
            }
        }

        // 5. Configure control-frame byte/rate accounting and wrap in `RelayedStream<S>`.
        let limits = match acl.tier {
            PlanTier::Free => self.config.free_limits,
            PlanTier::Paid => self.config.paid_limits,
        };
        if !self.pen_windows.contains_key(&acl.group_id) {
            self.prune_expired_pen_windows();
        }
        let pen_window = self
            .pen_windows
            .entry(acl.group_id)
            .or_insert_with(|| Arc::new(RollingByteWindow::new(limits.pen_rolling_window)))
            .clone();
        ws_framed.configure_control_accounting(
            pen_window.clone(),
            self.metrics.clone(),
            self.config.client_ping_burst,
            self.config.client_ping_per_sec,
        );
        let relayed_stream = RelayedStream::new(ws_framed, self.key_cache.clone());

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (packet_tx, packet_rx) = mpsc::channel(self.config.send_queue_depth);
        let (control_tx, control_rx) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let slot_released = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = oneshot::channel::<()>();

        let router_clone = self.clone();
        let actor_cancel = cancel.clone();
        let actor_released = slot_released.clone();
        let task = tokio::spawn(async move {
            let _tcp_guards = tcp_guards;
            // Gate actor start until `register_peer_atomic` succeeds so an immediate
            // stream EOF can never run `unregister_peer` before registration!
            if ready_rx.await.is_err() {
                return;
            }
            router_clone
                .run_peer_actor(PeerActorArgs {
                    group_id: acl.group_id,
                    peer_id,
                    conn_id,
                    tier: acl.tier,
                    limits,
                    pen_window,
                    stream: relayed_stream,
                    last_rx_frame_bytes,
                    control_rx_bytes,
                    packet_rx,
                    control_rx,
                    cancel: actor_cancel,
                    slot_released: actor_released,
                })
                .await;
        });

        let handle = PeerHandle {
            conn_id,
            tier: acl.tier,
            packet_tx,
            control_tx,
            cancel,
            abort_handle: task.abort_handle(),
            slot_released,
        };

        // 6. Re-verify ACL under per-peer lock, commit capacity ticket, register atomically,
        //    and evict any prior WS for `peer_id` before releasing the actor to run.
        if let Err(err) = self.register_peer_atomic(acl.group_id, peer_id, handle, &mut ticket) {
            drop(ready_tx);
            drop(ticket);
            self.metrics
                .auth_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }
        let _ = ready_tx.send(());
        self.metrics.accepts_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn register_peer_atomic(
        &self,
        group_id: GroupId,
        peer_id: PeerId,
        new_handle: PeerHandle,
        ticket: &mut AdmissionTicket,
    ) -> Result<()> {
        let _peer_guard = self.lock_peer(&peer_id);

        // Re-verify active ACL inside the per-peer lock to close the TOCTOU window
        // between initial lookup and registration!
        let Some(current_acl) = self.acl_store.lookup_active(&peer_id) else {
            return Err(RelayError::UnauthorizedPeer);
        };
        if current_acl.group_id != group_id || current_acl.tier != new_handle.tier {
            return Err(RelayError::UnauthorizedPeer);
        }

        let new_conn_id = new_handle.conn_id;

        // Commit the in-flight admission ticket atomically under `admission_lock`.
        let was_replacing = {
            let mut adm = self.admission_lock.lock().expect("poisoned");
            let Some(entry) = adm.in_flight.remove(&peer_id) else {
                return Err(RelayError::UnauthorizedPeer);
            };
            debug_assert_eq!(entry.ticket_id, ticket.ticket_id);
            ticket.committed = true;

            match entry.mode {
                InFlightMode::Replacing {
                    old_tier, new_tier, ..
                } => {
                    if old_tier == PlanTier::Paid && new_tier == PlanTier::Free {
                        adm.pending_free_swaps = adm.pending_free_swaps.saturating_sub(1);
                        self.metrics
                            .connections_paid_active
                            .fetch_sub(1, Ordering::Relaxed);
                        self.metrics
                            .connections_free_active
                            .fetch_add(1, Ordering::Relaxed);
                    } else if old_tier == PlanTier::Free && new_tier == PlanTier::Paid {
                        self.metrics
                            .connections_free_active
                            .fetch_sub(1, Ordering::Relaxed);
                        self.metrics
                            .connections_paid_active
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    true
                }
                InFlightMode::Reserved { .. } => false,
            }
        };

        // If peer was previously in a DIFFERENT group, evict it and clear its `sent_to` state first.
        let mut evicted_old: Option<PeerHandle> = None;
        if let Some(prev) = self.peer_index.get(&peer_id) {
            let (old_group, old_conn_id) = *prev.value();
            drop(prev);
            if old_group != group_id {
                let reaped = self
                    .groups
                    .remove_if_mut(&old_group, |_, map| {
                        if let Some((_, h)) =
                            map.remove_if(&peer_id, |_, h| h.conn_id == old_conn_id)
                        {
                            evicted_old = Some(h);
                        }
                        map.is_empty()
                    })
                    .is_some();
                if reaped {
                    // Retain `pen_windows[old_group]` until its rolling window naturally expires.
                    self.sent_to.retain(|(g, _), _| *g != old_group);
                    self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
                } else {
                    self.notify_peer_gone_in_group(old_group, peer_id);
                }
                self.sent_to.remove(&(old_group, peer_id));
            }
        }

        let mut is_new_group = false;
        let replaced_same_group = {
            let group_map = self.groups.entry(group_id).or_insert_with(|| {
                is_new_group = true;
                DashMap::new()
            });
            group_map.insert(peer_id, new_handle)
        };
        if is_new_group {
            self.metrics.groups_active.fetch_add(1, Ordering::Relaxed);
        }

        self.peer_index.insert(peer_id, (group_id, new_conn_id));

        // Atomic 1-WS eviction: immediately cancel & abort old socket — zero lingering sockets!
        for old_handle in evicted_old.into_iter().chain(replaced_same_group) {
            if was_replacing {
                if !old_handle.slot_released.swap(true, Ordering::AcqRel) {
                    self.metrics
                        .disconnects_total
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else {
                self.release_or_transfer_slot_locked(
                    peer_id,
                    old_handle.conn_id,
                    old_handle.tier,
                    &old_handle.slot_released,
                );
            }
            old_handle.force_disconnect();
            self.metrics.evictions_total.fetch_add(1, Ordering::Relaxed);
            debug!(peer = %hex::encode(&peer_id[..4]), "atomically evicted prior WS for EndpointId");
        }

        Ok(())
    }

    fn unregister_peer(
        &self,
        group_id: GroupId,
        peer_id: PeerId,
        conn_id: u64,
        tier: PlanTier,
        slot_released: &AtomicBool,
    ) {
        let _peer_guard = self.lock_peer(&peer_id);

        let mut was_active = false;
        self.peer_index
            .remove_if(&peer_id, |_, (g, c)| *g == group_id && *c == conn_id);

        let group_reaped = self
            .groups
            .remove_if_mut(&group_id, |_, map| {
                if map
                    .remove_if(&peer_id, |_, h| h.conn_id == conn_id)
                    .is_some()
                {
                    was_active = true;
                }
                map.is_empty()
            })
            .is_some();

        if group_reaped {
            // Keep `pen_windows[group_id]` intact across empty-group reaps so disconnect +
            // reconnect cannot reset the per-pen rolling byte cap (`#4322` Low).
            self.sent_to.retain(|(g, _), _| *g != group_id);
            self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
        }

        self.release_or_transfer_slot_locked(peer_id, conn_id, tier, slot_released);

        if was_active {
            self.notify_peer_gone_in_group(group_id, peer_id);
        }
    }

    async fn run_peer_actor(&self, args: PeerActorArgs) {
        let PeerActorArgs {
            group_id,
            peer_id,
            conn_id,
            tier,
            limits,
            pen_window,
            mut stream,
            last_rx_frame_bytes,
            control_rx_bytes,
            mut packet_rx,
            mut control_rx,
            cancel,
            slot_released,
        } = args;

        let mut ping_tracker = PingTracker::new(self.config.ping_timeout);
        let mut ping_interval = tokio::time::interval(self.config.ping_interval);
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_interval.tick().await;

        let mut device_bucket =
            TokenBucket::new(limits.device_burst_bytes, limits.device_bytes_per_sec as f64);
        let mut client_ping_bucket = TokenBucket::new(
            u64::from(self.config.client_ping_burst),
            self.config.client_ping_per_sec,
        );
        let mut rate_limit_notified = false;
        let write_timeout = self.config.write_timeout;

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    trace!("peer actor cancelled");
                    break;
                }
                // Always keep reading inbound frames — NEVER pause reads during rate limiting
                // so ClientToRelayMsg::Pong responses are processed without interruption.
                maybe_msg = stream.next() => {
                    let Some(res) = maybe_msg else {
                        break;
                    };
                    let msg = match res {
                        Ok(m) => m,
                        Err(err) => {
                            debug!(%err, "peer stream recv error");
                            break;
                        }
                    };
                    let now = Instant::now();
                    let raw_ws_bytes = last_rx_frame_bytes.load(Ordering::Relaxed);
                    let ctrl_ws_bytes = control_rx_bytes.swap(0, Ordering::Relaxed);
                    if ctrl_ws_bytes > 0 {
                        // RFC 6455 Ping/Pong control bytes are already recorded in `pen_window`
                        // inside `HogmanWsStream`; charge them against the per-device bucket too.
                        device_bucket.charge_unconditional(ctrl_ws_bytes, now);
                    }
                    ping_interval.reset();

                    match msg {
                        ClientToRelayMsg::Pong(data) => {
                            // Always count ALL WS payload bytes, but NEVER block or drop Pong!
                            device_bucket.charge_unconditional(raw_ws_bytes, now);
                            pen_window.record_unconditional(raw_ws_bytes, now);
                            ping_tracker.pong_received(data);
                        }
                        ClientToRelayMsg::Ping(data) => {
                            device_bucket.charge_unconditional(raw_ws_bytes, now);
                            pen_window.record_unconditional(raw_ws_bytes, now);
                            if client_ping_bucket.try_consume(1, now) {
                                if write_frame(&mut stream, RelayToClientMsg::Pong(data), write_timeout).await.is_err() {
                                    break;
                                }
                            } else {
                                self.metrics.pings_dropped_total.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ClientToRelayMsg::Datagrams { dst_endpoint_id, datagrams } => {
                            // Count ALL WS payload bytes (frame header + 32B key + ECN/batch + payload).
                            let frame_bytes = raw_ws_bytes.max(
                                (34 + if datagrams.segment_size.is_some() { 2 } else { 0 } + datagrams.contents.len()) as u64
                            );
                            let device_ok = device_bucket.try_consume(frame_bytes, now);
                            let pen_ok = if device_ok {
                                pen_window.try_consume(frame_bytes, limits.pen_rolling_byte_cap, now)
                            } else {
                                false
                            };

                            if device_ok && pen_ok {
                                let dst: PeerId = *dst_endpoint_id.as_bytes();
                                self.forward_within_group(group_id, peer_id, dst, datagrams);
                            } else {
                                self.metrics.packets_rate_limited_total.fetch_add(1, Ordering::Relaxed);
                                self.metrics.bytes_rate_limited_total.fetch_add(frame_bytes, Ordering::Relaxed);
                                if !rate_limit_notified {
                                    rate_limit_notified = true;
                                    if write_frame(
                                        &mut stream,
                                        RelayToClientMsg::Status(Status::RateLimited),
                                        write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                maybe_pkt = packet_rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        break;
                    };
                    if pkt.datagrams.contents.len() + 36 > MAX_PACKET_SIZE {
                        continue;
                    }
                    let Ok(src_id) = self.key_cache.key_from_slice(&pkt.src) else {
                        continue;
                    };
                    if write_frame(
                        &mut stream,
                        RelayToClientMsg::Datagrams {
                            remote_endpoint_id: src_id,
                            datagrams: pkt.datagrams,
                        },
                        write_timeout,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                maybe_ctrl = control_rx.recv() => {
                    let Some(ctrl) = maybe_ctrl else {
                        break;
                    };
                    if write_frame(&mut stream, ctrl, write_timeout).await.is_err() {
                        break;
                    }
                }
                _ = ping_tracker.timeout() => {
                    debug!("peer keepalive pong timed out");
                    break;
                }
                _ = ping_interval.tick() => {
                    let data = ping_tracker.new_ping();
                    if write_frame(&mut stream, RelayToClientMsg::Ping(data), write_timeout).await.is_err() {
                        break;
                    }
                }
            }
        }

        self.unregister_peer(group_id, peer_id, conn_id, tier, &slot_released);
    }
}

struct PeerActorArgs {
    group_id: GroupId,
    peer_id: PeerId,
    conn_id: u64,
    tier: PlanTier,
    limits: TierRateLimits,
    pen_window: Arc<RollingByteWindow>,
    stream: RelayedStream<HogmanWsStream<RelayIo>>,
    last_rx_frame_bytes: Arc<AtomicU64>,
    control_rx_bytes: Arc<AtomicU64>,
    packet_rx: mpsc::Receiver<ForwardedPacket>,
    control_rx: mpsc::Receiver<RelayToClientMsg>,
    cancel: CancellationToken,
    slot_released: Arc<AtomicBool>,
}

async fn write_frame(
    stream: &mut RelayedStream<HogmanWsStream<RelayIo>>,
    msg: RelayToClientMsg,
    timeout: Duration,
) -> std::result::Result<(), ()> {
    tokio::time::timeout(timeout, async {
        stream.send(msg).await.map_err(|_| ())?;
        stream.flush().await.map_err(|_| ())
    })
    .await
    .map_err(|_| ())?
}
