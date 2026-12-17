//! `ArcSwap` ACL store, `seq`-ordered push receiver, Ed25519-signed on-disk
//! fallback snapshot, and systemd `READY=1` readiness gating for `hogman-relay`.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::metrics::RelayMetrics;
use crate::{GroupId, PeerId, PlanTier, RelayError, Result};

/// Domain separation prefix for Ed25519-signed on-disk ACL snapshots.
const ACL_SNAPSHOT_DOMAIN: &[u8] = b"hogman-relay-acl-snapshot-v1";

/// Maximum body size accepted on `POST /internal/acl` (16 MiB).
const MAX_ACL_PUSH_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Authorization record for one authenticated peer `EndpointId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAcl {
    pub group_id: GroupId,
    pub tier: PlanTier,
    pub active: bool,
}

/// Wire/JSON representation of a single peer ACL entry (hex-encoded 32-byte keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub peer_id_hex: String,
    pub group_id_hex: String,
    pub tier: PlanTier,
    pub active: bool,
}

impl AclEntry {
    /// Builds an [`AclEntry`] from raw 32-byte peer and group identifiers.
    pub fn from_raw(peer_id: PeerId, group_id: GroupId, tier: PlanTier, active: bool) -> Self {
        Self {
            peer_id_hex: hex::encode(peer_id),
            group_id_hex: hex::encode(group_id),
            tier,
            active,
        }
    }

    /// Parses and validates raw 32-byte peer and group IDs.
    pub fn into_raw(self) -> Result<(PeerId, PeerAcl)> {
        let peer_id = decode_hex_32(&self.peer_id_hex, "peer_id_hex")?;
        let group_id = decode_hex_32(&self.group_id_hex, "group_id_hex")?;
        Ok((
            peer_id,
            PeerAcl {
                group_id,
                tier: self.tier,
                active: self.active,
            },
        ))
    }
}

/// Sequenced ACL update pushed by `hogman-registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AclUpdate {
    /// Complete table replacement (initial bootstrap, 60 s reconciliation, or gap resync).
    Snapshot { seq: u64, entries: Vec<AclEntry> },
    /// Incremental delta strictly advancing `seq == applied + 1`.
    Delta {
        seq: u64,
        #[serde(default)]
        upserts: Vec<AclEntry>,
        #[serde(default)]
        revocations_hex: Vec<String>,
    },
}

impl AclUpdate {
    /// Returns the monotonic sequence number of this update.
    pub fn seq(&self) -> u64 {
        match self {
            Self::Snapshot { seq, .. } | Self::Delta { seq, .. } => *seq,
        }
    }
}

/// Result of applying an [`AclUpdate`] to [`AclStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Update applied cleanly; `revoked_peers` lists all previously-active peers
    /// that were revoked, removed, or moved to another `GroupId` and must be kicked.
    Applied {
        applied_seq: u64,
        revoked_peers: Vec<PeerId>,
    },
    /// Update sequence `<= applied` was already processed; dropped idempotently.
    IgnoredStale { applied_seq: u64, received_seq: u64 },
    /// Delta skipped one or more sequence numbers (`seq > applied + 1`); caller must push a Snapshot.
    ResyncRequired {
        applied_seq: u64,
        expected_seq: u64,
        received_seq: u64,
    },
}

/// Immutable in-memory ACL snapshot stored inside `ArcSwap`.
#[derive(Debug, Clone, Default)]
pub struct AclTable {
    pub seq: u64,
    pub initialized: bool,
    pub peers: HashMap<PeerId, PeerAcl>,
}

impl AclTable {
    /// Looks up `peer_id` and returns its [`PeerAcl`] only if `active == true`.
    pub fn get_active(&self, peer_id: &PeerId) -> Option<PeerAcl> {
        self.peers.get(peer_id).copied().filter(|acl| acl.active)
    }

    /// Number of currently active peers in the ACL table.
    pub fn active_count(&self) -> usize {
        self.peers.values().filter(|acl| acl.active).count()
    }
}

/// Callback invoked synchronously whenever an ACL update revokes, reassigns,
/// or downgrades (`Paid -> Free`) active peers.
pub type RevocationCallback = Arc<dyn Fn(&[PeerId]) + Send + Sync>;

/// Callback invoked synchronously after an ACL snapshot is stored so the router
/// can reconcile all currently connected peers against the authoritative table.
pub type ReconcileCallback = Arc<dyn Fn(&AclTable) + Send + Sync>;

/// Optional persistence configuration for signed on-disk ACL snapshots.
pub struct SnapshotPersistence {
    pub path: PathBuf,
    pub signing_key: SigningKey,
}

impl fmt::Debug for SnapshotPersistence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotPersistence")
            .field("path", &self.path)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

/// Thread-safe `ArcSwap`-backed ACL store with `seq` ordering, readiness gating,
/// instant revocation hook, and optional signed on-disk fallback persistence.
pub struct AclStore {
    table: ArcSwap<AclTable>,
    apply_lock: Mutex<()>,
    ready: AtomicBool,
    ready_notify: Notify,
    on_revoke: Mutex<Vec<RevocationCallback>>,
    on_reconcile: Mutex<Vec<ReconcileCallback>>,
    persistence: Option<SnapshotPersistence>,
    metrics: Arc<RelayMetrics>,
}

impl fmt::Debug for AclStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.table.load();
        f.debug_struct("AclStore")
            .field("applied_seq", &snap.seq)
            .field("initialized", &snap.initialized)
            .field("ready", &self.is_ready())
            .field("active_peers", &snap.active_count())
            .finish()
    }
}

impl AclStore {
    /// Creates an empty, uninitialized ACL store (`is_ready() == false`).
    pub fn new(metrics: Arc<RelayMetrics>) -> Self {
        Self {
            table: ArcSwap::from_pointee(AclTable::default()),
            apply_lock: Mutex::new(()),
            ready: AtomicBool::new(false),
            ready_notify: Notify::new(),
            on_revoke: Mutex::new(Vec::new()),
            on_reconcile: Mutex::new(Vec::new()),
            persistence: None,
            metrics,
        }
    }

    /// Creates an ACL store that automatically saves signed snapshots after each applied update.
    pub fn with_persistence(
        metrics: Arc<RelayMetrics>,
        persistence: SnapshotPersistence,
    ) -> Self {
        Self {
            persistence: Some(persistence),
            ..Self::new(metrics)
        }
    }

    /// Registers a hook invoked immediately when active peers are revoked, reassigned,
    /// or downgraded from `Paid` to `Free`.
    pub fn register_revocation_hook(&self, hook: RevocationCallback) {
        self.on_revoke.lock().expect("poisoned").push(hook);
    }

    /// Registers a hook invoked immediately after a full ACL snapshot is applied so
    /// the router can reconcile every live socket against the new authoritative ACL table.
    pub fn register_reconcile_hook(&self, hook: ReconcileCallback) {
        self.on_reconcile.lock().expect("poisoned").push(hook);
    }

    /// Lock-free O(1) lookup for incoming V3 relay connections.
    pub fn lookup_active(&self, peer_id: &PeerId) -> Option<PeerAcl> {
        self.table.load().get_active(peer_id)
    }

    /// Returns a cheap `Arc` snapshot of the current [`AclTable`].
    pub fn snapshot(&self) -> Arc<AclTable> {
        self.table.load_full()
    }

    /// Returns the highest applied ACL sequence number.
    pub fn applied_seq(&self) -> u64 {
        self.table.load().seq
    }

    /// Returns `true` once an initial ACL snapshot (network or verified disk fallback) is loaded.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Waits asynchronously until [`Self::is_ready`] becomes `true`.
    pub async fn wait_ready(&self) {
        while !self.is_ready() {
            let notified = self.ready_notify.notified();
            if self.is_ready() {
                break;
            }
            notified.await;
        }
    }

    /// Loads a verified Ed25519-signed on-disk ACL snapshot as startup fallback.
    pub fn load_verified_snapshot_from_disk(
        &self,
        path: &Path,
        verifying_key: &VerifyingKey,
    ) -> Result<u64> {
        let update = load_verified_snapshot(path, verifying_key)?;
        let seq = update.seq();
        match self.apply_update(update)? {
            ApplyOutcome::Applied { applied_seq, .. }
            | ApplyOutcome::IgnoredStale { applied_seq, .. } => Ok(applied_seq),
            ApplyOutcome::ResyncRequired { .. } => {
                Err(RelayError::Acl(format!("unexpected resync on snapshot seq {seq}")))
            }
        }
    }

    /// Applies a `seq`-ordered [`AclUpdate`] atomically.
    ///
    /// - Drops `seq <= applied` (after initial load) idempotently.
    /// - Signals [`ApplyOutcome::ResyncRequired`] on `Delta` when `seq > applied + 1`
    ///   (or when a `Delta` arrives before initial bootstrap with `seq > 1`).
    /// - Invokes all registered revocation hooks immediately for newly inactive,
    ///   removed, or reassigned peers.
    pub fn apply_update(&self, update: AclUpdate) -> Result<ApplyOutcome> {
        let _guard = self.apply_lock.lock().expect("poisoned");
        let current = self.table.load_full();

        let is_snapshot = matches!(update, AclUpdate::Snapshot { .. });
        let (next_table, revoked_peers) = match update {
            AclUpdate::Snapshot { seq, entries } => {
                if current.initialized && seq <= current.seq {
                    return Ok(ApplyOutcome::IgnoredStale {
                        applied_seq: current.seq,
                        received_seq: seq,
                    });
                }

                let mut next_peers = HashMap::with_capacity(entries.len());
                for entry in entries {
                    let (peer_id, acl) = entry.into_raw()?;
                    next_peers.insert(peer_id, acl);
                }

                // Every previously active peer that is now missing, inactive, changed GroupID,
                // or downgraded from Paid -> Free must be kicked immediately.
                let mut revoked = Vec::new();
                for (peer_id, old_acl) in &current.peers {
                    if !old_acl.active {
                        continue;
                    }
                    match next_peers.get(peer_id) {
                        Some(new_acl)
                            if new_acl.active
                                && new_acl.group_id == old_acl.group_id
                                && !(old_acl.tier == PlanTier::Paid
                                    && new_acl.tier == PlanTier::Free) => {}
                        _ => revoked.push(*peer_id),
                    }
                }

                let next = AclTable {
                    seq,
                    initialized: true,
                    peers: next_peers,
                };
                (next, revoked)
            }
            AclUpdate::Delta {
                seq,
                upserts,
                revocations_hex,
            } => {
                if current.initialized && seq <= current.seq {
                    return Ok(ApplyOutcome::IgnoredStale {
                        applied_seq: current.seq,
                        received_seq: seq,
                    });
                }
                let expected = if current.initialized {
                    current.seq.saturating_add(1)
                } else {
                    1
                };
                if seq > expected || (!current.initialized && seq == 0) {
                    self.metrics
                        .acl_resync_required_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(ApplyOutcome::ResyncRequired {
                        applied_seq: current.seq,
                        expected_seq: expected,
                        received_seq: seq,
                    });
                }

                let mut next_peers = current.peers.clone();
                let mut revoked = Vec::new();

                for entry in upserts {
                    let (peer_id, new_acl) = entry.into_raw()?;
                    if let Some(old_acl) = next_peers.get(&peer_id)
                        && old_acl.active
                        && (!new_acl.active
                            || old_acl.group_id != new_acl.group_id
                            || (old_acl.tier == PlanTier::Paid && new_acl.tier == PlanTier::Free))
                    {
                        revoked.push(peer_id);
                    }
                    next_peers.insert(peer_id, new_acl);
                }

                for rev_hex in revocations_hex {
                    let peer_id = decode_hex_32(&rev_hex, "revocations_hex")?;
                    if let Some(existing) = next_peers.get_mut(&peer_id) {
                        if existing.active {
                            existing.active = false;
                            revoked.push(peer_id);
                        }
                    } else {
                        // Record explicit revocation kick even if peer was connected earlier.
                        revoked.push(peer_id);
                    }
                }

                let next = AclTable {
                    seq,
                    initialized: true,
                    peers: next_peers,
                };
                (next, revoked)
            }
        };

        let applied_seq = next_table.seq;
        if let Some(persist) = &self.persistence
            && let Err(err) =
                save_signed_snapshot(&persist.path, &next_table, &persist.signing_key)
        {
            warn!(%err, "failed to persist signed ACL snapshot to disk");
        }

        let next_arc = Arc::new(next_table);
        self.table.store(next_arc.clone());
        self.metrics
            .acl_applied_seq
            .store(applied_seq, Ordering::Relaxed);

        if !self.ready.swap(true, Ordering::AcqRel) {
            self.ready_notify.notify_waiters();
            info!(applied_seq, "relay ACL store initialized and ready");
        }

        if !revoked_peers.is_empty() {
            let hooks = self.on_revoke.lock().expect("poisoned").clone();
            for hook in hooks {
                hook(&revoked_peers);
            }
        }

        if is_snapshot {
            let reconcile_hooks = self.on_reconcile.lock().expect("poisoned").clone();
            for hook in reconcile_hooks {
                hook(&next_arc);
            }
        }

        Ok(ApplyOutcome::Applied {
            applied_seq,
            revoked_peers,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SignedSnapshotFile {
    version: u8,
    seq: u64,
    entries: Vec<AclEntry>,
    signature_hex: String,
}

fn snapshot_signing_digest(seq: u64, entries: &[AclEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ACL_SNAPSHOT_DOMAIN);
    hasher.update(&seq.to_be_bytes());
    hasher.update(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        hasher.update(entry.peer_id_hex.as_bytes());
        hasher.update(b":");
        hasher.update(entry.group_id_hex.as_bytes());
        hasher.update(b":");
        hasher.update(match entry.tier {
            PlanTier::Free => b"free",
            PlanTier::Paid => b"paid",
        });
        hasher.update(if entry.active { b":1\n" } else { b":0\n" });
    }
    *hasher.finalize().as_bytes()
}

/// Atomically persists an Ed25519-signed ACL snapshot to `path`.
pub fn save_signed_snapshot(path: &Path, table: &AclTable, signing_key: &SigningKey) -> Result<()> {
    let mut entries: Vec<AclEntry> = table
        .peers
        .iter()
        .map(|(peer_id, acl)| AclEntry::from_raw(*peer_id, acl.group_id, acl.tier, acl.active))
        .collect();
    // Canonical deterministic ordering by peer_id_hex for stable signing digest.
    entries.sort_by(|a, b| a.peer_id_hex.cmp(&b.peer_id_hex));

    let digest = snapshot_signing_digest(table.seq, &entries);
    let sig: Signature = signing_key.sign(&digest);

    let file_obj = SignedSnapshotFile {
        version: 1,
        seq: table.seq,
        entries,
        signature_hex: hex::encode(sig.to_bytes()),
    };

    let json = serde_json::to_vec(&file_obj)
        .map_err(|err| RelayError::Acl(format!("serialize snapshot failed: {err}")))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(&json)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Loads and strictly verifies (`verify_strict`) an Ed25519-signed ACL snapshot from `path`.
pub fn load_verified_snapshot(path: &Path, verifying_key: &VerifyingKey) -> Result<AclUpdate> {
    let bytes = std::fs::read(path)?;
    let parsed: SignedSnapshotFile = serde_json::from_slice(&bytes)
        .map_err(|err| RelayError::Acl(format!("parse signed snapshot failed: {err}")))?;
    if parsed.version != 1 {
        return Err(RelayError::Acl(format!(
            "unsupported ACL snapshot version {}",
            parsed.version
        )));
    }
    let sig_bytes = hex::decode(&parsed.signature_hex)
        .map_err(|err| RelayError::Acl(format!("invalid snapshot signature hex: {err}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| RelayError::Acl("snapshot signature must be 64 bytes".to_string()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let digest = snapshot_signing_digest(parsed.seq, &parsed.entries);
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|err| RelayError::Acl(format!("ACL snapshot signature verification failed: {err}")))?;

    Ok(AclUpdate::Snapshot {
        seq: parsed.seq,
        entries: parsed.entries,
    })
}

/// Optional mTLS client certificate hook for internal ACL push authorization.
pub trait MtlsAuthorizer: fmt::Debug + Send + Sync + 'static {
    /// Returns `true` if the presented peer DER certificate chain is authorized to push ACLs.
    fn authorize_peer_certs(&self, cert_chain_der: &[Vec<u8>]) -> bool;
}

/// Constant-time SHA-256 leaf-certificate fingerprint authorizer for internal mTLS admin pushes.
#[derive(Clone)]
pub struct PinnedClientCertAuthorizer {
    allowed_pins: Vec<[u8; 32]>,
}

impl fmt::Debug for PinnedClientCertAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedClientCertAuthorizer")
            .field("pin_count", &self.allowed_pins.len())
            .finish()
    }
}

impl PinnedClientCertAuthorizer {
    /// Constructs a pin authorizer from one or more 32-byte SHA-256 leaf certificate fingerprints.
    pub fn new(allowed_pins: Vec<[u8; 32]>) -> Result<Self> {
        if allowed_pins.is_empty() {
            return Err(RelayError::Tls(
                "at least one admin client certificate SHA-256 pin is required".to_owned(),
            ));
        }
        Ok(Self { allowed_pins })
    }

    /// Parses one or more 64-character hex SHA-256 leaf fingerprints (optional `sha256:` prefix).
    pub fn from_hex_pins(pins_hex: &[String]) -> Result<Self> {
        let mut parsed = Vec::new();
        for raw in pins_hex {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let stripped = trimmed
                    .strip_prefix("sha256:")
                    .or_else(|| trimmed.strip_prefix("SHA256:"))
                    .unwrap_or(trimmed);
                let pin = decode_hex_32(stripped, "admin_client_pin")?;
                parsed.push(pin);
            }
        }
        Self::new(parsed)
    }

    /// Computes the SHA-256 fingerprint of a DER-encoded X.509 certificate.
    pub fn cert_sha256(cert_der: &[u8]) -> [u8; 32] {
        let digest = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .expect("TLS13_AES_128_GCM_SHA256 is TLS 1.3")
            .common
            .hash_provider
            .hash(cert_der);
        digest
            .as_ref()
            .try_into()
            .expect("SHA-256 digest is always 32 bytes")
    }
}

impl MtlsAuthorizer for PinnedClientCertAuthorizer {
    fn authorize_peer_certs(&self, cert_chain_der: &[Vec<u8>]) -> bool {
        let Some(leaf) = cert_chain_der.first() else {
            return false;
        };
        let fp = Self::cert_sha256(leaf);
        let mut matched = 0u8;
        for pin in &self.allowed_pins {
            matched |= fp.ct_eq(pin).unwrap_u8();
        }
        matched == 1
    }
}

/// Authentication configuration for the internal ACL push HTTP API.
#[derive(Clone)]
pub struct AclPushAuth {
    bearer_token: Option<String>,
    mtls_authorizer: Option<Arc<dyn MtlsAuthorizer>>,
}

impl fmt::Debug for AclPushAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclPushAuth")
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("mtls_enabled", &self.mtls_authorizer.is_some())
            .finish()
    }
}

impl AclPushAuth {
    /// Authenticates pushes via a constant-time Bearer token.
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            bearer_token: Some(token.into()),
            mtls_authorizer: None,
        }
    }

    /// Authenticates pushes via an mTLS peer-cert authorizer hook (optionally combined with Bearer).
    pub fn with_mtls(mut self, authorizer: Arc<dyn MtlsAuthorizer>) -> Self {
        self.mtls_authorizer = Some(authorizer);
        self
    }

    /// Creates an mTLS-only push auth configuration.
    pub fn mtls_only(authorizer: Arc<dyn MtlsAuthorizer>) -> Self {
        Self {
            bearer_token: None,
            mtls_authorizer: Some(authorizer),
        }
    }

    /// Verifies incoming push credentials (constant-time Bearer and/or mTLS peer cert chain).
    pub fn verify(
        &self,
        auth_header: Option<&str>,
        peer_certs_der: Option<&[Vec<u8>]>,
    ) -> bool {
        if let Some(expected) = &self.bearer_token {
            let ok = auth_header.is_some_and(|hdr| {
                let mut parts = hdr.split_ascii_whitespace();
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(scheme), Some(tok), None) if scheme.eq_ignore_ascii_case("bearer") => {
                        bool::from(tok.as_bytes().ct_eq(expected.as_bytes()))
                    }
                    _ => false,
                }
            });
            if !ok {
                return false;
            }
        }
        if let Some(mtls) = &self.mtls_authorizer {
            let Some(certs) = peer_certs_der else {
                return false;
            };
            if !mtls.authorize_peer_certs(certs) {
                return false;
            }
        }
        self.bearer_token.is_some() || self.mtls_authorizer.is_some()
    }
}

/// Handles `POST /internal/acl`, `GET /internal/acl/status`, and `GET /metrics`
/// on the internal admin HTTP listener.
pub async fn handle_admin_request(
    req: Request<Incoming>,
    acl_store: Arc<AclStore>,
    auth: Arc<AclPushAuth>,
    metrics: Arc<RelayMetrics>,
    peer_certs_der: Option<Vec<Vec<u8>>>,
) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/metrics") => {
            let body = metrics.render_prometheus();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
                .body(Full::new(Bytes::from(body)))
                .expect("valid metrics response")
        }
        (&Method::GET, "/ping") => Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .expect("valid ping response"),
        (&Method::GET, "/internal/acl/status") => {
            let hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !auth.verify(hdr, peer_certs_der.as_deref()) {
                return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
            }
            let snap = acl_store.snapshot();
            let body = serde_json::json!({
                "ready": acl_store.is_ready(),
                "applied_seq": snap.seq,
                "active_peers": snap.active_count(),
            })
            .to_string();
            json_response(StatusCode::OK, body)
        }
        (&Method::POST, "/internal/acl") => {
            let hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !auth.verify(hdr, peer_certs_der.as_deref()) {
                return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
            }

            let limited = Limited::new(req.into_body(), MAX_ACL_PUSH_BODY_BYTES);
            let collected = match limited.collect().await {
                Ok(c) => c.to_bytes(),
                Err(err) => {
                    debug!(%err, "failed reading ACL push body");
                    return json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        r#"{"error":"body too large or read error"}"#,
                    );
                }
            };

            let update: AclUpdate = match serde_json::from_slice(&collected) {
                Ok(u) => u,
                Err(err) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": format!("invalid ACL JSON: {err}")})
                            .to_string(),
                    );
                }
            };

            match acl_store.apply_update(update) {
                Ok(ApplyOutcome::Applied {
                    applied_seq,
                    revoked_peers,
                }) => json_response(
                    StatusCode::OK,
                    serde_json::json!({
                        "status": "applied",
                        "applied_seq": applied_seq,
                        "revoked_count": revoked_peers.len(),
                    })
                    .to_string(),
                ),
                Ok(ApplyOutcome::IgnoredStale {
                    applied_seq,
                    received_seq,
                }) => json_response(
                    StatusCode::OK,
                    serde_json::json!({
                        "status": "ignored_stale",
                        "applied_seq": applied_seq,
                        "received_seq": received_seq,
                    })
                    .to_string(),
                ),
                Ok(ApplyOutcome::ResyncRequired {
                    applied_seq,
                    expected_seq,
                    received_seq,
                }) => json_response(
                    StatusCode::CONFLICT,
                    serde_json::json!({
                        "status": "resync_required",
                        "resync_required": true,
                        "applied_seq": applied_seq,
                        "expected_seq": expected_seq,
                        "received_seq": received_seq,
                    })
                    .to_string(),
                ),
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": err.to_string()}).to_string(),
                ),
            }
        }
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"not found")))
            .expect("valid 404 response"),
    }
}

fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(body.into()))
        .expect("valid JSON response")
}

/// Sends `READY=1` to systemd via `NOTIFY_SOCKET` when running under `Type=notify`.
///
/// Safe no-op when `NOTIFY_SOCKET` is unset or on non-Unix platforms.
pub fn notify_systemd_ready() -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let Some(socket_path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(false);
        };
        if socket_path.is_empty() {
            return Ok(false);
        }
        let sock = UnixDatagram::unbound()?;
        sock.send_to(b"READY=1\n", socket_path)?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        Ok(false)
    }
}

fn decode_hex_32(input: &str, field: &str) -> Result<[u8; 32]> {
    let decoded = hex::decode(input)
        .map_err(|err| RelayError::Acl(format!("invalid hex in {field}: {err}")))?;
    decoded
        .try_into()
        .map_err(|_| RelayError::Acl(format!("{field} must decode to exactly 32 bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn acl_sequence_ordering_resync_and_revocation_hook() {
        let metrics = Arc::new(RelayMetrics::new());
        let store = AclStore::new(metrics.clone());
        assert!(!store.is_ready());

        let kicked = Arc::new(Mutex::new(Vec::<PeerId>::new()));
        let kicked_clone = kicked.clone();
        store.register_revocation_hook(Arc::new(move |peers| {
            kicked_clone.lock().unwrap().extend_from_slice(peers);
        }));

        let g1 = [0x11; 32];
        let p1 = [0xA1; 32];
        let p2 = [0xA2; 32];

        // Snapshot seq=1 initializes store and sets readiness.
        let out = store
            .apply_update(AclUpdate::Snapshot {
                seq: 1,
                entries: vec![AclEntry::from_raw(p1, g1, PlanTier::Paid, true)],
            })
            .unwrap();
        assert!(matches!(
            out,
            ApplyOutcome::Applied {
                applied_seq: 1,
                ..
            }
        ));
        assert!(store.is_ready());
        assert_eq!(
            store.lookup_active(&p1),
            Some(PeerAcl {
                group_id: g1,
                tier: PlanTier::Paid,
                active: true,
            })
        );

        // Stale seq <= 1 ignored idempotently.
        assert_eq!(
            store
                .apply_update(AclUpdate::Delta {
                    seq: 1,
                    upserts: vec![],
                    revocations_hex: vec![hex::encode(p1)],
                })
                .unwrap(),
            ApplyOutcome::IgnoredStale {
                applied_seq: 1,
                received_seq: 1
            }
        );
        assert!(store.lookup_active(&p1).is_some());

        // Gap seq=3 (> 1 + 1) triggers ResyncRequired without applying.
        assert_eq!(
            store
                .apply_update(AclUpdate::Delta {
                    seq: 3,
                    upserts: vec![AclEntry::from_raw(p2, g1, PlanTier::Free, true)],
                    revocations_hex: vec![],
                })
                .unwrap(),
            ApplyOutcome::ResyncRequired {
                applied_seq: 1,
                expected_seq: 2,
                received_seq: 3,
            }
        );
        assert!(store.lookup_active(&p2).is_none());

        // Exact delta seq=2 adds p2 and revokes p1 -> hook fires for p1.
        let out = store
            .apply_update(AclUpdate::Delta {
                seq: 2,
                upserts: vec![AclEntry::from_raw(p2, g1, PlanTier::Free, true)],
                revocations_hex: vec![hex::encode(p1)],
            })
            .unwrap();
        assert_eq!(
            out,
            ApplyOutcome::Applied {
                applied_seq: 2,
                revoked_peers: vec![p1],
            }
        );
        assert!(store.lookup_active(&p1).is_none());
        assert!(store.lookup_active(&p2).is_some());
        assert_eq!(*kicked.lock().unwrap(), vec![p1]);
    }

    #[test]
    fn signed_on_disk_snapshot_roundtrip_and_tamper_rejection() {
        let signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let verifying_key = signing_key.verifying_key();

        let dir = std::env::temp_dir().join(format!(
            "hogman-relay-acl-test-{}",
            std::process::id()
        ));
        let path = dir.join("acl-snapshot.json");
        let _ = std::fs::remove_file(&path);

        let metrics = Arc::new(RelayMetrics::new());
        let store = AclStore::with_persistence(
            metrics.clone(),
            SnapshotPersistence {
                path: path.clone(),
                signing_key: signing_key.clone(),
            },
        );

        let p1 = [0x01; 32];
        let g1 = [0x99; 32];
        store
            .apply_update(AclUpdate::Snapshot {
                seq: 42,
                entries: vec![AclEntry::from_raw(p1, g1, PlanTier::Paid, true)],
            })
            .unwrap();

        // Reload into a fresh store using the verifying key -> succeeds and marks ready.
        let restored = AclStore::new(Arc::new(RelayMetrics::new()));
        let seq = restored
            .load_verified_snapshot_from_disk(&path, &verifying_key)
            .expect("verified reload");
        assert_eq!(seq, 42);
        assert!(restored.is_ready());
        assert!(restored.lookup_active(&p1).is_some());

        // Wrong verifying key -> fail closed!
        let wrong_vk = SigningKey::from_bytes(&[0x66; 32]).verifying_key();
        assert!(load_verified_snapshot(&path, &wrong_vk).is_err());

        // Tampered JSON payload -> fail closed!
        let mut raw = std::fs::read_to_string(&path).unwrap();
        raw = raw.replace("\"seq\":42", "\"seq\":43");
        std::fs::write(&path, raw).unwrap();
        assert!(load_verified_snapshot(&path, &verifying_key).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_auth_masks_debug_and_verifies_bearer_and_mtls() {
        #[derive(Debug)]
        struct TestMtls(AtomicUsize);
        impl MtlsAuthorizer for TestMtls {
            fn authorize_peer_certs(&self, cert_chain_der: &[Vec<u8>]) -> bool {
                self.0.fetch_add(1, Ordering::Relaxed);
                cert_chain_der.first().is_some_and(|c| c == b"trusted-cert")
            }
        }

        let auth = AclPushAuth::bearer("super-secret-bearer")
            .with_mtls(Arc::new(TestMtls(AtomicUsize::new(0))));
        assert!(!format!("{auth:?}").contains("super-secret-bearer"));
        assert!(!auth.verify(Some("Bearer wrong"), Some(&[b"trusted-cert".to_vec()])));
        assert!(!auth.verify(Some("Bearer super-secret-bearer"), None));
        assert!(!auth.verify(
            Some("Bearer super-secret-bearer"),
            Some(&[b"evil-cert".to_vec()])
        ));
        assert!(auth.verify(
            Some("Bearer super-secret-bearer"),
            Some(&[b"trusted-cert".to_vec()])
        ));
    }
}
