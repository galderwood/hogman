//! In-memory daemon event bus (`DaemonEventBus`) and metadata-only [`DaemonEvent`] schema
//! shared across host-only `ipc.sock` `events` subscriptions and opt-in `api.sock` `/v1/events`.
//!
//! Security & bounded-memory invariants (`§3.4`, `§5.1`):
//! - Bounded `tokio::sync::broadcast` ring of [`DAEMON_EVENT_BUS_CAPACITY`] (`64`) events.
//!   Slow subscribers experiencing `RecvError::Lagged` MUST disconnect cleanly immediately.
//! - Strictly metadata-only: NEVER carries raw `SecretDrop` plaintext/ciphertext, raw
//!   `AgentResult` payloads, `GMK`, or signing keys.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use hogman_dag::{AuthorityState, DirectorySnapshot, Ed25519PublicKey, GroupId, HostShareKind};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use hogman_client_core::share_query::{ResolvedShareRoute, resolve_effective_stream_services};
use hogman_client_core::state::PenClientRecord;

/// Bounded capacity of the daemon's in-memory broadcast event bus (`§3.4`).
pub const DAEMON_EVENT_BUS_CAPACITY: usize = 64;

/// Formats the canonical composite directory cache key `"{owner_epoch}:{gmk_epoch}:{dir_seq}"`
/// (`§5.1`: `dir_seq` resets when epochs rotate, so clients MUST cache by this full ETag).
pub fn format_directory_etag(owner_epoch: u64, gmk_epoch: u64, dir_seq: u64) -> String {
    format!("{owner_epoch}:{gmk_epoch}:{dir_seq}")
}

/// Metadata-only event emitted by `hogman daemon` onto [`DaemonEventBus`].
///
/// NEVER carries raw `SecretDrop` or `AgentResult` bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonEvent {
    MemberJoined {
        pen: String,
        group_id: String,
        peer_id: String,
        handle: String,
        device_name: String,
    },
    MemberRevoked {
        pen: String,
        group_id: String,
        peer_id: String,
    },
    DirectoryUpdated {
        pen: String,
        group_id: String,
        owner_epoch: u64,
        gmk_epoch: u64,
        dir_seq: u64,
        directory_etag: String,
    },
    ShareUpdated {
        pen: String,
        group_id: String,
        share_slug: String,
        fqdn: String,
    },
    /// Metadata-only `ALPN_STREAM` service discovery transition (`HostShareKind::Stream = 4`, `RT-4`).
    StreamShareUpdated {
        pen: String,
        group_id: String,
        slug: String,
        host_peer_id: String,
        /// `"added" | "updated" | "removed"`
        action: String,
    },
    MessageReceived {
        pen: String,
        group_id: String,
        /// `"dm" | "secret_drop" | "agent_result"`
        kind: String,
        msg_id: String,
        sender_peer_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<String>,
        received_at_unix: i64,
    },
    ShoutReceived {
        pen: String,
        group_id: String,
        msg_id: String,
        sender_peer_id: String,
        received_at_unix: i64,
    },
    PenRevoked {
        pen: String,
        group_id: String,
        reason: String,
    },
    /// Host-only persistent `ALPN_STREAM` dial lifecycle state transition (`RT-1`).
    ///
    /// Strictly excluded from opt-in container `api.sock` `/v1/events` (`is_api_visible() == false`)
    /// to preserve `#5608` tunnel isolation, and carries ONLY fixed reason tokens (zero local
    /// bind paths, ports, headers, or raw OS error strings).
    DialStateChanged {
        pen: String,
        group_id: String,
        name: String,
        service: String,
        peer_id: String,
        /// `"idle" | "connected" | "reconnecting" | "denied" | "bind_error" | "stopped"`
        state: String,
        /// Optional fixed reason token: `"remote_closed" | "direct_loss" |
        /// "relay_handshake_timeout" | "stream_denied" | "peer_revoked" | "peer_not_host" |
        /// "pen_revoked" | "bind_error" | "removed"`
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Host-only notification when a peer-published `SignedWakeConfig` enters
    /// `PendingConsent`, `ReconsentRequired`, or `Cleared` (Design v2.1 §6).
    ///
    /// Strictly excluded from opt-in container `api.sock` `/v1/events` (`is_api_visible() == false`)
    /// to preserve `#5608` isolation; NEVER carries raw webhook URLs, paths, queries, headers,
    /// bearer tokens, or static JSON bodies.
    WakeConfigReceived {
        pen: String,
        group_id: String,
        bot_peer_id: String,
        config_seq: u64,
        /// `"pending_consent" | "reconsent_required" | "cleared"`
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_fp: Option<String>,
    },
    /// Host-only notification when a validly signed same-host `SignedWakeConfig` rotation
    /// updates an already-`Trusted` or `HalfOpenProbe` binding (Design v2.1 §6.2).
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    WakeConfigRotated {
        pen: String,
        group_id: String,
        bot_peer_id: String,
        config_seq: u64,
        path_changed: bool,
    },
    /// Host-only notification when outbound wake failures trip a binding's circuit breaker
    /// into `PausedCircuitBreaker` (Design v2.1 §7.3).
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    WakeCircuitBreakerTripped {
        pen: String,
        group_id: String,
        bot_peer_id: String,
        /// `"consecutive_4xx" | "consecutive_transient" | "half_open_probe_failed"`
        reason: String,
    },
    /// Host-only notification emitted on a publishing bot when a previously authorized waker
    /// recorded in `published_wakers` is revoked in Layer-0 (Design v2.1 §4.2).
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    WakeRotationRequired {
        pen: String,
        group_id: String,
        waker_peer_id: String,
        url_host: String,
        config_seq: u64,
    },
    /// Host-only notification when a direct P2P file/folder transfer offer arrives (`#6178`).
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    TransferOfferReceived {
        pen: String,
        group_id: String,
        transfer_id: String,
        sender_peer_id: String,
        /// `"file" | "folder"`
        kind: String,
        root_name: String,
        file_count: u32,
        total_bytes: u64,
        expires_at_unix: i64,
    },
    /// Host-only throttled progress update (`>= 250 ms` or file boundaries) for an active transfer.
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    TransferProgress {
        pen: String,
        group_id: String,
        transfer_id: String,
        /// `"inbound" | "outbound"`
        direction: String,
        files_done: u32,
        file_count: u32,
        bytes_done: u64,
        total_bytes: u64,
    },
    /// Host-only completion notice for a verified direct P2P transfer (never carries host paths).
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    TransferCompleted {
        pen: String,
        group_id: String,
        transfer_id: String,
        /// `"inbound" | "outbound"`
        direction: String,
        files_verified: u32,
        bytes_verified: u64,
    },
    /// Host-only failure notice for a direct P2P transfer carrying strictly fixed reason tokens.
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    TransferFailed {
        pen: String,
        group_id: String,
        transfer_id: String,
        /// `"inbound" | "outbound"`
        direction: String,
        reason: String,
    },
    /// Host-only decline notice for a direct P2P transfer offer carrying strictly fixed reason tokens.
    ///
    /// Strictly excluded from `api.sock` `/v1/events` (`is_api_visible() == false`, `#5608`).
    TransferDeclined {
        pen: String,
        group_id: String,
        transfer_id: String,
        /// `"inbound" | "outbound"`
        direction: String,
        reason: String,
    },
}

impl DaemonEvent {
    /// Returns the pen slug associated with this event.
    pub fn pen(&self) -> &str {
        match self {
            Self::MemberJoined { pen, .. }
            | Self::MemberRevoked { pen, .. }
            | Self::DirectoryUpdated { pen, .. }
            | Self::ShareUpdated { pen, .. }
            | Self::StreamShareUpdated { pen, .. }
            | Self::MessageReceived { pen, .. }
            | Self::ShoutReceived { pen, .. }
            | Self::PenRevoked { pen, .. }
            | Self::DialStateChanged { pen, .. }
            | Self::WakeConfigReceived { pen, .. }
            | Self::WakeConfigRotated { pen, .. }
            | Self::WakeCircuitBreakerTripped { pen, .. }
            | Self::WakeRotationRequired { pen, .. }
            | Self::TransferOfferReceived { pen, .. }
            | Self::TransferProgress { pen, .. }
            | Self::TransferCompleted { pen, .. }
            | Self::TransferFailed { pen, .. }
            | Self::TransferDeclined { pen, .. } => pen,
        }
    }

    /// Returns the 64-hex `GroupId` associated with this event.
    pub fn group_id(&self) -> &str {
        match self {
            Self::MemberJoined { group_id, .. }
            | Self::MemberRevoked { group_id, .. }
            | Self::DirectoryUpdated { group_id, .. }
            | Self::ShareUpdated { group_id, .. }
            | Self::StreamShareUpdated { group_id, .. }
            | Self::MessageReceived { group_id, .. }
            | Self::ShoutReceived { group_id, .. }
            | Self::PenRevoked { group_id, .. }
            | Self::DialStateChanged { group_id, .. }
            | Self::WakeConfigReceived { group_id, .. }
            | Self::WakeConfigRotated { group_id, .. }
            | Self::WakeCircuitBreakerTripped { group_id, .. }
            | Self::WakeRotationRequired { group_id, .. }
            | Self::TransferOfferReceived { group_id, .. }
            | Self::TransferProgress { group_id, .. }
            | Self::TransferCompleted { group_id, .. }
            | Self::TransferFailed { group_id, .. }
            | Self::TransferDeclined { group_id, .. } => group_id,
        }
    }

    /// Returns the SSE `event:` wire name matching `#[serde(tag = "type", rename_all = "snake_case")]`.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::MemberJoined { .. } => "member_joined",
            Self::MemberRevoked { .. } => "member_revoked",
            Self::DirectoryUpdated { .. } => "directory_updated",
            Self::ShareUpdated { .. } => "share_updated",
            Self::StreamShareUpdated { .. } => "stream_share_updated",
            Self::MessageReceived { .. } => "message_received",
            Self::ShoutReceived { .. } => "shout_received",
            Self::PenRevoked { .. } => "pen_revoked",
            Self::DialStateChanged { .. } => "dial_state_changed",
            Self::WakeConfigReceived { .. } => "wake_config_received",
            Self::WakeConfigRotated { .. } => "wake_config_rotated",
            Self::WakeCircuitBreakerTripped { .. } => "wake_circuit_breaker_tripped",
            Self::WakeRotationRequired { .. } => "wake_rotation_required",
            Self::TransferOfferReceived { .. } => "transfer_offer_received",
            Self::TransferProgress { .. } => "transfer_progress",
            Self::TransferCompleted { .. } => "transfer_completed",
            Self::TransferFailed { .. } => "transfer_failed",
            Self::TransferDeclined { .. } => "transfer_declined",
        }
    }

    /// Returns `true` iff this event is [`DaemonEvent::PenRevoked`].
    pub const fn is_pen_revoked(&self) -> bool {
        matches!(self, Self::PenRevoked { .. })
    }

    /// Returns `true` iff this event is safe to emit over opt-in `api.sock` `/v1/events`.
    ///
    /// Uses an exhaustive `match` so any future host-only daemon event must make an explicit
    /// `api.sock` visibility decision. [`DaemonEvent::DialStateChanged`] and all wake
    /// lifecycle events return `false` to preserve `#5608` host isolation.
    pub const fn is_api_visible(&self) -> bool {
        match self {
            Self::MemberJoined { .. }
            | Self::MemberRevoked { .. }
            | Self::DirectoryUpdated { .. }
            | Self::ShareUpdated { .. }
            | Self::StreamShareUpdated { .. }
            | Self::MessageReceived { .. }
            | Self::ShoutReceived { .. }
            | Self::PenRevoked { .. } => true,
            Self::DialStateChanged { .. }
            | Self::WakeConfigReceived { .. }
            | Self::WakeConfigRotated { .. }
            | Self::WakeCircuitBreakerTripped { .. }
            | Self::WakeRotationRequired { .. }
            | Self::TransferOfferReceived { .. }
            | Self::TransferProgress { .. }
            | Self::TransferCompleted { .. }
            | Self::TransferFailed { .. }
            | Self::TransferDeclined { .. } => false,
        }
    }
}

/// Bounded in-memory fan-out event bus (`capacity = 64`) owned by `hogman daemon`.
#[derive(Debug, Clone)]
pub struct DaemonEventBus {
    tx: broadcast::Sender<DaemonEvent>,
}

impl Default for DaemonEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonEventBus {
    /// Creates a new bounded event bus with capacity [`DAEMON_EVENT_BUS_CAPACITY`] (`64`).
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(DAEMON_EVENT_BUS_CAPACITY);
        Self { tx }
    }

    /// Publishes `event` to all active subscribers (no-op when no subscribers are connected).
    pub fn publish(&self, event: DaemonEvent) {
        let _ = self.tx.send(event);
    }

    /// Subscribes a new receiver to future events on the bus.
    pub fn subscribe(&self) -> broadcast::Receiver<DaemonEvent> {
        self.tx.subscribe()
    }
}

/// Compact per-pen state snapshot tracked in memory by `DaemonInner` so reconciliation
/// deterministically diffs membership, directory ETag, and resolved shares to emit
/// [`DaemonEvent`]s without spurious duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PenEventSnapshot {
    pub pen_slug: String,
    pub group_id_hex: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    /// Active device pubkey -> `(handle, device_name, is_host)`.
    pub members: BTreeMap<Ed25519PublicKey, (String, String, bool)>,
    /// Share slug -> `(fqdn, host_pubkey, kind)`.
    pub shares: BTreeMap<String, (String, Ed25519PublicKey, HostShareKind)>,
    /// Advertised `ALPN_STREAM` service `(host_pubkey, slug)` -> `(http_identity, allow_relay)`.
    pub stream_services: BTreeMap<(Ed25519PublicKey, String), (bool, bool)>,
}

impl PenEventSnapshot {
    pub fn capture(
        rec: &PenClientRecord,
        authority: Option<&AuthorityState>,
        resolved_shares: &[ResolvedShareRoute],
    ) -> Self {
        let dir: Option<&DirectorySnapshot> = rec.directory.as_ref();
        let owner_epoch = authority.map_or(rec.owner_epoch, AuthorityState::owner_epoch);
        let gmk_epoch = authority.map_or(rec.gmk_epoch, AuthorityState::gmk_epoch);
        let dir_seq = rec.directory_seq;

        let mut members = BTreeMap::new();
        if let Some(st) = authority {
            for (pk, dev_rec) in st.active_devices() {
                let is_host = dev_rec.is_host && st.is_host_active(pk);
                let (handle, device_name) = dir
                    .and_then(|d| d.members.get(pk))
                    .map(|p| (p.handle.clone(), p.device_name.clone()))
                    .unwrap_or_else(|| (pk.to_hex()[..12].to_owned(), "device".to_owned()));
                members.insert(*pk, (handle, device_name, is_host));
            }
        } else if let Some(d) = dir {
            for (pk, profile) in &d.members {
                let is_host = *pk == rec.device_pubkey && rec.is_host;
                members.insert(
                    *pk,
                    (profile.handle.clone(), profile.device_name.clone(), is_host),
                );
            }
        }

        let mut shares = BTreeMap::new();
        for s in resolved_shares {
            shares.insert(s.share_slug.clone(), (s.fqdn.clone(), s.host_pubkey, s.kind));
        }

        let mut stream_services = BTreeMap::new();
        if let Some(st) = authority {
            for svc in resolve_effective_stream_services(st, rec) {
                stream_services.insert(
                    (svc.host_peer_id, svc.slug),
                    (svc.http_identity, svc.allow_relay),
                );
            }
        }

        Self {
            pen_slug: rec.pen_slug.clone(),
            group_id_hex: rec.group_id.to_hex(),
            owner_epoch,
            gmk_epoch,
            dir_seq,
            members,
            shares,
            stream_services,
        }
    }
}

/// Computes the deterministic sequence of [`DaemonEvent`]s representing transitions from `prev`
/// to `next`.
pub fn diff_pen_event_snapshots(
    prev: &PenEventSnapshot,
    next: &PenEventSnapshot,
) -> Vec<DaemonEvent> {
    let mut out = Vec::new();
    let pen = &next.pen_slug;
    let gid = &next.group_id_hex;

    for (pk, (handle, device_name, _is_host)) in &next.members {
        if !prev.members.contains_key(pk) {
            out.push(DaemonEvent::MemberJoined {
                pen: pen.clone(),
                group_id: gid.clone(),
                peer_id: pk.to_hex(),
                handle: handle.clone(),
                device_name: device_name.clone(),
            });
        }
    }

    for pk in prev.members.keys() {
        if !next.members.contains_key(pk) {
            out.push(DaemonEvent::MemberRevoked {
                pen: pen.clone(),
                group_id: gid.clone(),
                peer_id: pk.to_hex(),
            });
        }
    }

    let host_role_changed = next.members.iter().any(|(pk, (_, _, next_is_host))| {
        prev.members
            .get(pk)
            .is_some_and(|(_, _, prev_is_host)| prev_is_host != next_is_host)
    });

    if (prev.owner_epoch, prev.gmk_epoch, prev.dir_seq)
        != (next.owner_epoch, next.gmk_epoch, next.dir_seq)
        || host_role_changed
    {
        out.push(DaemonEvent::DirectoryUpdated {
            pen: pen.clone(),
            group_id: gid.clone(),
            owner_epoch: next.owner_epoch,
            gmk_epoch: next.gmk_epoch,
            dir_seq: next.dir_seq,
            directory_etag: format_directory_etag(next.owner_epoch, next.gmk_epoch, next.dir_seq),
        });
    }

    for (slug, next_val) in &next.shares {
        if prev.shares.get(slug) != Some(next_val) {
            out.push(DaemonEvent::ShareUpdated {
                pen: pen.clone(),
                group_id: gid.clone(),
                share_slug: slug.clone(),
                fqdn: next_val.0.clone(),
            });
        }
    }
    for (slug, prev_val) in &prev.shares {
        if !next.shares.contains_key(slug) {
            out.push(DaemonEvent::ShareUpdated {
                pen: pen.clone(),
                group_id: gid.clone(),
                share_slug: slug.clone(),
                fqdn: prev_val.0.clone(),
            });
        }
    }

    for (key, next_hints) in &next.stream_services {
        match prev.stream_services.get(key) {
            None => {
                out.push(DaemonEvent::StreamShareUpdated {
                    pen: pen.clone(),
                    group_id: gid.clone(),
                    slug: key.1.clone(),
                    host_peer_id: key.0.to_hex(),
                    action: "added".to_owned(),
                });
            }
            Some(prev_hints) if prev_hints != next_hints => {
                out.push(DaemonEvent::StreamShareUpdated {
                    pen: pen.clone(),
                    group_id: gid.clone(),
                    slug: key.1.clone(),
                    host_peer_id: key.0.to_hex(),
                    action: "updated".to_owned(),
                });
            }
            Some(_) => {}
        }
    }
    for key in prev.stream_services.keys() {
        if !next.stream_services.contains_key(key) {
            out.push(DaemonEvent::StreamShareUpdated {
                pen: pen.clone(),
                group_id: gid.clone(),
                slug: key.1.clone(),
                host_peer_id: key.0.to_hex(),
                action: "removed".to_owned(),
            });
        }
    }

    out
}

/// Helper building a [`DaemonEvent::PenRevoked`] event.
pub fn pen_revoked_event(
    pen_slug: impl Into<String>,
    group_id: &GroupId,
    reason: impl Into<String>,
) -> DaemonEvent {
    DaemonEvent::PenRevoked {
        pen: pen_slug.into(),
        group_id: group_id.to_hex(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    #[test]
    fn event_bus_capacity_64_flags_lagged_slow_reader() {
        let bus = DaemonEventBus::new();
        let mut rx = bus.subscribe();
        for i in 0..(DAEMON_EVENT_BUS_CAPACITY + 5) {
            bus.publish(DaemonEvent::ShoutReceived {
                pen: "dev-lab".to_owned(),
                group_id: "aa".repeat(32),
                msg_id: format!("{i:032x}"),
                sender_peer_id: "bb".repeat(32),
                received_at_unix: 1_750_000_000 + i as i64,
            });
        }
        match rx.try_recv() {
            Err(broadcast::error::TryRecvError::Lagged(n)) => assert_eq!(n, 5),
            other => panic!("expected Lagged(5), got {other:?}"),
        }
    }

    #[test]
    fn daemon_event_serializes_as_snake_case_tagged_metadata_only() {
        let ev = DaemonEvent::DirectoryUpdated {
            pen: "dev-lab".to_owned(),
            group_id: "11".repeat(32),
            owner_epoch: 2,
            gmk_epoch: 3,
            dir_seq: 7,
            directory_etag: format_directory_etag(2, 3, 7),
        };
        let val = serde_json::to_value(&ev).unwrap();
        assert_eq!(val["type"], "directory_updated");
        assert_eq!(val["directory_etag"], "2:3:7");
        assert_eq!(ev.event_type(), "directory_updated");
        assert!(ev.is_api_visible());

        let msg_ev = DaemonEvent::MessageReceived {
            pen: "dev-lab".to_owned(),
            group_id: "11".repeat(32),
            kind: "secret_drop".to_owned(),
            msg_id: "22".repeat(16),
            sender_peer_id: "33".repeat(32),
            app: None,
            received_at_unix: 1_750_000_000,
        };
        let msg_val = serde_json::to_value(&msg_ev).unwrap();
        assert_eq!(msg_val["type"], "message_received");
        assert!(msg_val.get("app").is_none());
        assert!(msg_val.get("body").is_none());
        assert!(msg_val.get("body_b64").is_none());

        let dial_ev = DaemonEvent::DialStateChanged {
            pen: "dev-lab".to_owned(),
            group_id: "11".repeat(32),
            name: "tickets".to_owned(),
            service: "tickets".to_owned(),
            peer_id: "44".repeat(32),
            state: "denied".to_owned(),
            reason: Some("peer_revoked".to_owned()),
        };
        let dial_val = serde_json::to_value(&dial_ev).unwrap();
        assert_eq!(dial_val["type"], "dial_state_changed");
        assert_eq!(dial_val["state"], "denied");
        assert_eq!(dial_val["reason"], "peer_revoked");
        assert_eq!(dial_ev.event_type(), "dial_state_changed");
        assert!(
            !dial_ev.is_api_visible(),
            "DialStateChanged MUST NEVER be visible on api.sock (#5608)"
        );
    }

    #[test]
    fn diff_pen_event_snapshots_emits_member_directory_and_share_events() {
        let pk_a = Ed25519SecretKey::generate().unwrap().public_key();
        let pk_b = Ed25519SecretKey::generate().unwrap().public_key();
        let gid_hex = GroupId::generate().unwrap().to_hex();

        let prev = PenEventSnapshot {
            pen_slug: "dev-lab".to_owned(),
            group_id_hex: gid_hex.clone(),
            owner_epoch: 1,
            gmk_epoch: 1,
            dir_seq: 1,
            members: BTreeMap::from([(pk_a, ("alice".to_owned(), "laptop".to_owned(), false))]),
            shares: BTreeMap::from([(
                "old".to_owned(),
                (
                    "old--dev-lab.p.hogpen.network".to_owned(),
                    pk_a,
                    HostShareKind::Web,
                ),
            )]),
            stream_services: BTreeMap::from([
                ((pk_a, "old-svc".to_owned()), (false, false)),
                ((pk_a, "chg-svc".to_owned()), (false, false)),
            ]),
        };
        let next = PenEventSnapshot {
            pen_slug: "dev-lab".to_owned(),
            group_id_hex: gid_hex.clone(),
            owner_epoch: 1,
            gmk_epoch: 2,
            dir_seq: 1,
            members: BTreeMap::from([(pk_b, ("bob".to_owned(), "box".to_owned(), true))]),
            shares: BTreeMap::from([(
                "new".to_owned(),
                (
                    "new--dev-lab.p.hogpen.network".to_owned(),
                    pk_b,
                    HostShareKind::Web,
                ),
            )]),
            stream_services: BTreeMap::from([
                ((pk_a, "chg-svc".to_owned()), (true, false)),
                ((pk_b, "new-svc".to_owned()), (false, true)),
            ]),
        };

        let events = diff_pen_event_snapshots(&prev, &next);
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::MemberJoined { peer_id, handle, device_name, .. }
                if peer_id == &pk_b.to_hex() && handle == "bob" && device_name == "box"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::MemberRevoked { peer_id, .. } if peer_id == &pk_a.to_hex()
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::DirectoryUpdated {
                owner_epoch: 1,
                gmk_epoch: 2,
                dir_seq: 1,
                directory_etag,
                ..
            } if directory_etag == "1:2:1"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::ShareUpdated { share_slug, .. } if share_slug == "new"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::ShareUpdated { share_slug, .. } if share_slug == "old"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::StreamShareUpdated { slug, host_peer_id, action, .. }
                if slug == "new-svc" && host_peer_id == &pk_b.to_hex() && action == "added"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::StreamShareUpdated { slug, host_peer_id, action, .. }
                if slug == "chg-svc" && host_peer_id == &pk_a.to_hex() && action == "updated"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            DaemonEvent::StreamShareUpdated { slug, host_peer_id, action, .. }
                if slug == "old-svc" && host_peer_id == &pk_a.to_hex() && action == "removed"
        )));
    }

    #[test]
    fn diff_pen_event_snapshots_emits_directory_updated_on_is_host_toggle_for_unpublished_worker() {
        let pk_worker = Ed25519SecretKey::generate().unwrap().public_key();
        let gid_hex = GroupId::generate().unwrap().to_hex();

        let prev = PenEventSnapshot {
            pen_slug: "gpu-lab".to_owned(),
            group_id_hex: gid_hex.clone(),
            owner_epoch: 1,
            gmk_epoch: 1,
            dir_seq: 3,
            members: BTreeMap::from([(
                pk_worker,
                ("worker".to_owned(), "gpu-1".to_owned(), true),
            )]),
            shares: BTreeMap::new(),
            stream_services: BTreeMap::new(),
        };

        // Demoting `is_host` (`true -> false`) with identical epochs/dir_seq and zero published
        // shares MUST still emit `directory_updated` so external pool routers re-query `/members`.
        let mut demoted = prev.clone();
        demoted.members.get_mut(&pk_worker).unwrap().2 = false;
        let demote_events = diff_pen_event_snapshots(&prev, &demoted);
        assert_eq!(
            demote_events,
            vec![DaemonEvent::DirectoryUpdated {
                pen: "gpu-lab".to_owned(),
                group_id: gid_hex.clone(),
                owner_epoch: 1,
                gmk_epoch: 1,
                dir_seq: 3,
                directory_etag: "1:1:3".to_owned(),
            }]
        );

        // Promoting `is_host` (`false -> true`) likewise emits `directory_updated`.
        let promote_events = diff_pen_event_snapshots(&demoted, &prev);
        assert_eq!(promote_events.len(), 1);
        assert!(matches!(
            promote_events[0],
            DaemonEvent::DirectoryUpdated {
                owner_epoch: 1,
                gmk_epoch: 1,
                dir_seq: 3,
                ..
            }
        ));

        // Unchanged snapshot emits zero events.
        assert!(diff_pen_event_snapshots(&prev, &prev).is_empty());
    }
}
