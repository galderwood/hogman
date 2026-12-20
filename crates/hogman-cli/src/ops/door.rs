//! Reusable async Timed Door opener session (`ops::door::DoorSession`) shared between
//! `hogman open` and the `hogman terminal` TUI (`D-98`, `#4782`, `#4795`, `#99`, `#4816`).
//!
//! Zero stdin/stdout/stderr/color/prompt coupling. Callers drive:
//! 1. [`DoorSession::open`] (populates `OpenDoorPayload.genesis_pk_owner` when `owner_epoch > 1`)
//! 2. Background [`DoorSession::heartbeat`] / [`DoorHeartbeatHandle::tick`] every 20s
//! 3. [`DoorSession::poll_knocks`] / [`DoorSession::process_knocks`] to challenge & verify knocks
//! 4. [`DoorSession::resolve_approve`] or [`DoorSession::resolve_reject`] after user confirmation
//! 5. [`DoorSession::close`] on exit, Ctrl-C, or timeout
//!
//! Preserves all security invariants:
//! - `genesis_pk_owner` is `Some(state.genesis_pk_owner())` only for member-opened doors at
//!   `owner_epoch > 1`; otherwise `None` (v0.2.3 byte-identical CBOR).
//! - Single CSPRNG `n_o` pinned per knock ID before sending challenge; never re-rolled on retry.
//! - Hard lifetime cap of [`DOOR_MAX_LIFETIME_KNOCKS`] (10) distinct knock IDs per door.
//! - Knock TTL clamped strictly to `first_seen_unix + DOOR_KNOCK_TTL_SECS`.
//! - At least [`DOOR_COMMIT_TTL_MARGIN_SECS`] (30s) remaining checked right before append / submit.
//! - Never sends `"rejected"` once Layer-0 `AddDevice` append succeeds.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::crypto::random_bytes;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CloseDoorPayload, DOOR_DEFAULT_TTL_SECS,
    DOOR_KNOCK_TTL_SECS, DOOR_MAX_LIFETIME_KNOCKS, DeviceKeyPop, DirectorySnapshot,
    DoorDeviceAddPayload, DoorHeartbeatPayload, DoorOpenerKind, DoorSasInput, Ed25519PublicKey,
    Ed25519SecretKey, Ed25519Signature, GroupId, HybridKemKeyPair, HybridKemPublicKey, InviteId,
    InviteSecret, LogOp, MemberProfile, OpenDoorPayload, PROTOCOL_VERSION, SealedDoorKnockMeta,
    SigAlg, UnsignedLogEntry, compute_door_knock_commitment, compute_door_knock_meta_hash,
    compute_door_sas, compute_owner_ek_hash, derive_pen_transport_key, format_verify_code,
    is_valid_door_code, normalize_and_validate_device_name, normalize_member_handle,
    open_door_knock_meta, parse_door_duration, seal_door_device_add_envelope, verify_device_pop,
    verify_door_knock_pop, wrap_gmk,
};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::registry_client::{DoorHeartbeatResponse, DoorKnockView, RegistryClient};
use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

use super::{
    DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, HydratedDirectory, load_or_hydrate_directory,
    load_or_init_master_seed, load_owner_secret_key_opt, load_verified_pen_gmk,
    publish_directory_with_state, sync_authority_state_from_registry, unix_now_secs,
};

/// Recommended foreground polling interval for active door knocks.
pub const DOOR_POLL_INTERVAL: Duration = Duration::from_millis(1500);
/// Grace window kept open after approving the lifetime-cap knock so joiners polling every 1.2s
/// reliably observe their terminal result before `close_door` runs (`I-135` R2-1).
pub const DOOR_POST_APPROVE_CLOSE_DELAY: Duration = Duration::from_secs(3);
/// TTL for member-opened door `SealedDeviceAddEnvelope` v2 owner-approval invites (`24h`).
pub const DOOR_MEMBER_DEVICE_ADD_TTL_SECS: u64 = 24 * 3600;
/// Minimum knock TTL remaining required immediately before committing `AddDevice` or registering
/// a member-door device-add invite (`S5`).
pub const DOOR_COMMIT_TTL_MARGIN_SECS: u64 = 30;
/// Maximum challenge send attempts per knock using the exact same pinned `n_o`.
pub const MAX_CHALLENGE_ATTEMPTS: u8 = 3;

const POST_APPEND_MAX_RETRIES: usize = 2;
const POST_APPEND_RETRY_DELAY: Duration = Duration::from_millis(150);

/// Resolves `--for` / `--no-timeout` into `max_duration_secs` (rejects malformed or over-7d values).
pub fn resolve_door_duration(
    duration: Option<&str>,
    no_timeout: bool,
) -> anyhow::Result<Option<u64>> {
    if no_timeout {
        return Ok(None);
    }
    match duration {
        Some(raw) => Ok(Some(parse_door_duration(raw)?)),
        None => Ok(Some(DOOR_DEFAULT_TTL_SECS)),
    }
}

/// Returns `true` iff `knock_id_hex` is exact 32 lowercase ASCII hex chars (`[0-9a-f]{32}`).
pub fn is_valid_knock_id_hex(knock_id_hex: &str) -> bool {
    knock_id_hex.len() == 32
        && knock_id_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn current_unix_secs_u64() -> u64 {
    u64::try_from(unix_now_secs()).unwrap_or(0)
}

/// Computes `effective_expires_at` clamped strictly to `first_seen_unix + DOOR_KNOCK_TTL_SECS`.
/// Missing or negative timestamps fail closed to `0` (immediately expired).
pub fn clamp_knock_expires_at(raw_expires_at_unix: i64, first_seen_unix: u64) -> u64 {
    let raw = u64::try_from(raw_expires_at_unix).unwrap_or(0);
    raw.min(first_seen_unix.saturating_add(DOOR_KNOCK_TTL_SECS))
}

/// Validates `OpenDoorResponse` fields returned by the registry before displaying or acting on them.
pub fn validate_open_door_response(
    door_code: &str,
    resp_window_id_hex: &str,
    expected_window_id: &[u8; 16],
) -> anyhow::Result<()> {
    if !is_valid_door_code(door_code) {
        bail!("registry returned invalid door_code format");
    }
    let expected_hex = hex::encode(expected_window_id);
    if resp_window_id_hex != expected_hex {
        bail!("registry returned mismatched window_id_hex");
    }
    Ok(())
}

/// Evaluates whether an owner-door knock collides with the owner's own handle, another member's
/// handle, or is a brand-new member handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerDoorHandleCase {
    NewMember,
    OwnerOwnDevice,
    OtherMemberCollision,
}

/// Classifies an incoming owner-door knock handle against the owner handle and active members.
pub fn classify_owner_door_handle(
    knock_handle: &str,
    owner_handle: Option<&str>,
    active_handles: &BTreeSet<String>,
) -> OwnerDoorHandleCase {
    let norm_knock = normalize_member_handle(knock_handle)
        .unwrap_or_else(|_| knock_handle.trim().to_ascii_lowercase());
    if let Some(oh) = owner_handle {
        let norm_owner =
            normalize_member_handle(oh).unwrap_or_else(|_| oh.trim().to_ascii_lowercase());
        if norm_knock == norm_owner {
            return OwnerDoorHandleCase::OwnerOwnDevice;
        }
    }
    if active_handles.contains(&norm_knock) {
        OwnerDoorHandleCase::OtherMemberCollision
    } else {
        OwnerDoorHandleCase::NewMember
    }
}

fn collect_active_member_handles(
    dir: &DirectorySnapshot,
    state: &AuthorityState,
) -> BTreeSet<String> {
    let mut handles = BTreeSet::new();
    for (pk, profile) in &dir.members {
        if !state.active_devices().contains_key(pk) {
            continue;
        }
        if let Ok(norm) = normalize_member_handle(&profile.handle) {
            handles.insert(norm);
        }
    }
    handles
}

fn member_has_device_name_collision(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    norm_handle: &str,
    candidate_device_name: &str,
) -> bool {
    let cand_norm = normalize_and_validate_device_name(candidate_device_name).ok();
    for (pk, profile) in &dir.members {
        if !state.active_devices().contains_key(pk) {
            continue;
        }
        if normalize_member_handle(&profile.handle).ok().as_deref() != Some(norm_handle) {
            continue;
        }
        match (
            cand_norm.as_deref(),
            normalize_and_validate_device_name(&profile.device_name).ok(),
        ) {
            (Some(cn), Some(en)) if cn == en => return true,
            _ => {
                if profile
                    .device_name
                    .eq_ignore_ascii_case(candidate_device_name)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Locally pinned knock record captured at challenge time (`B1`, `B2`).
#[derive(Debug, Clone)]
pub struct PinnedKnock {
    pub n_o: [u8; 32],
    pub commitment: [u8; 32],
    pub sealed_meta_cbor: Vec<u8>,
    pub first_seen: tokio::time::Instant,
    pub first_seen_unix: u64,
    pub expires_at: u64, // clamped <= first_seen_unix + DOOR_KNOCK_TTL_SECS
    pub challenge_attempts: u8,
    pub challenged: bool,
    pub abandoned: bool,
}

impl PinnedKnock {
    /// Returns `true` if this knock has exceeded either its monotonic or clamped wall-clock TTL.
    pub fn is_expired(&self, now_mono: tokio::time::Instant, now_unix: u64) -> bool {
        now_mono >= self.first_seen + Duration::from_secs(DOOR_KNOCK_TTL_SECS)
            || now_unix >= self.expires_at
    }

    /// Returns `true` if at least [`DOOR_COMMIT_TTL_MARGIN_SECS`] remains on both monotonic and
    /// clamped wall-clock deadlines.
    pub fn has_commit_margin(&self, now_mono: tokio::time::Instant, now_unix: u64) -> bool {
        let margin = Duration::from_secs(DOOR_COMMIT_TTL_MARGIN_SECS);
        let mono_remaining = (self.first_seen + Duration::from_secs(DOOR_KNOCK_TTL_SECS))
            .saturating_duration_since(now_mono);
        mono_remaining >= margin
            && self.expires_at.saturating_sub(now_unix) >= DOOR_COMMIT_TTL_MARGIN_SECS
    }
}

/// Shared liveness state between the heartbeat task, Ctrl-C watcher, and door loop (`S4`).
#[derive(Debug, Clone)]
pub struct DoorLiveness {
    pub open_rx: watch::Receiver<bool>,
    pub ctrl_c_flag: Arc<AtomicBool>,
    pub deadline: Option<tokio::time::Instant>,
}

impl DoorLiveness {
    /// Returns `true` if the door is still open, not interrupted by Ctrl-C, and before deadline.
    pub fn is_still_open(&self) -> bool {
        *self.open_rx.borrow()
            && !self.ctrl_c_flag.load(Ordering::SeqCst)
            && self
                .deadline
                .is_none_or(|dl| tokio::time::Instant::now() < dl)
    }

    /// Waits until the door watch channel closes or flips to `false`, or Ctrl-C is flagged.
    pub async fn wait_closed(&self) -> &'static str {
        let mut rx = self.open_rx.clone();
        loop {
            if !*rx.borrow_and_update() || self.ctrl_c_flag.load(Ordering::SeqCst) {
                return if self.ctrl_c_flag.load(Ordering::SeqCst) {
                    "closed by Ctrl-C"
                } else {
                    "door closed by registry or heartbeat failure"
                };
            }
            if rx.changed().await.is_err() {
                return "door closed by registry or heartbeat failure";
            }
        }
    }

    /// Returns a short human-readable reason for why the door is no longer open.
    pub fn closed_reason(&self) -> &'static str {
        if self.ctrl_c_flag.load(Ordering::SeqCst) {
            "closed by Ctrl-C"
        } else if self
            .deadline
            .is_some_and(|dl| tokio::time::Instant::now() >= dl)
        {
            "door duration reached"
        } else {
            "heartbeat ended or door closed"
        }
    }
}

/// Builds an [`OpenDoorPayload`] for the given authority state, setting `genesis_pk_owner` to
/// `Some(state.genesis_pk_owner())` only for member-opened doors at `owner_epoch > 1`, and `None`
/// otherwise (keeping epoch-1 and owner-door payloads byte-identical to v0.2.3).
#[allow(clippy::too_many_arguments)]
pub fn build_open_door_payload(
    state: &AuthorityState,
    opener_kind: DoorOpenerKind,
    opener_pubkey: Ed25519PublicKey,
    opener_device_pubkey: Ed25519PublicKey,
    door_kem_pk: HybridKemPublicKey,
    window_id: [u8; 16],
    nonce: [u8; 16],
    opened_at_unix: i64,
    max_duration_secs: Option<u64>,
) -> OpenDoorPayload {
    OpenDoorPayload {
        group_id: state.group_id(),
        owner_epoch: state.owner_epoch(),
        window_id,
        opener_kind,
        opener_pubkey,
        opener_device_pubkey,
        door_kem_pk,
        opened_at_unix,
        max_duration_secs,
        nonce,
        genesis_hash: state.genesis_hash(),
        pk_owner: state.pk_owner(),
        owner_ek_hash: state.owner_ek_hash().copied().unwrap_or([0u8; 32]),
        genesis_pk_owner: (opener_kind == DoorOpenerKind::Member && state.owner_epoch() > 1)
            .then_some(state.genesis_pk_owner()),
    }
}

/// Kind of verified knock awaiting user approval/rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingKnockKind {
    OwnerNewMember,
    OwnerOwnDevice,
    MemberOwnDevice,
}

/// A cryptographically verified, revealed knock awaiting explicit opener confirmation.
#[derive(Debug, Clone)]
pub struct VerifiedDoorKnock {
    pub knock_id_hex: String,
    pub kind: PendingKnockKind,
    pub norm_handle: String,
    pub raw_handle: String,
    pub device_name: String,
    pub sas_code: u32,
    pub sas_formatted: String,
    pub transcript_hash: [u8; 32],
    pub expires_at_unix: u64,
    pub pk_joiner: Ed25519PublicKey,
    pub joiner_kem_pub: HybridKemPublicKey,
    pub device_pop: DeviceKeyPop,
    pub pinned: PinnedKnock,
}

/// Event emitted while processing a poll batch on a [`DoorSession`].
#[derive(Debug, Clone)]
pub enum DoorEvent {
    /// Verified knock ready to display with its 6-digit SAS code for `[y/N]` confirmation.
    KnockReady(Box<VerifiedDoorKnock>),
    /// Knock was automatically rejected (tamper, missing challenge, expired, collision, etc.).
    KnockAutoRejected {
        knock_id_hex: String,
        reason: String,
    },
    /// Knock was silently ignored (malformed id, already expired before challenge, etc.).
    KnockIgnored {
        knock_id_hex: String,
        reason: String,
    },
    /// Transient challenge error (will retry with the exact same pinned `n_o` up to `max_attempts`).
    ChallengeFailed {
        knock_id_hex: String,
        attempt: u8,
        max_attempts: u8,
        error: String,
    },
}

/// Result of a single [`DoorSession::poll_knocks`] or [`DoorSession::process_knocks`] step.
#[derive(Debug, Clone)]
pub struct DoorPollBatch {
    pub events: Vec<DoorEvent>,
    pub close_reason: Option<&'static str>,
    pub poll_error: Option<String>,
}

/// Result of attempting to approve a [`VerifiedDoorKnock`] via [`DoorSession::resolve_approve`].
#[derive(Debug, Clone)]
pub enum ResolveKnockOutcome {
    /// Owner door committed `AddDevice` on Layer-0 and resolved the knock as `"approved"`.
    Approved {
        handle: String,
        device_name: String,
        post_append_warnings: Vec<String>,
    },
    /// Member door submitted `SealedDeviceAddEnvelope` v2 and resolved as `"pending_owner_approval"`.
    PendingOwnerApproval {
        device_name: String,
        invite_id_hex: String,
    },
    /// Knock could not be approved (collision, expired margin, etc.) and was rejected.
    Rejected { reason: String },
    /// Door closed before commit; knock was rejected best-effort.
    DoorClosed { reason: &'static str },
    /// Layer-0 `AddDevice` append succeeded, but a subsequent error occurred. Callers MUST NOT
    /// send `"rejected"` for this knock.
    CommittedWithError { error: String },
}

/// Clonable handle allowing Ctrl-C watchers or UI exit handlers to immediately signal shutdown.
#[derive(Clone)]
pub struct DoorShutdownHandle {
    open_tx: watch::Sender<bool>,
    ctrl_c_flag: Arc<AtomicBool>,
}

impl fmt::Debug for DoorShutdownHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoorShutdownHandle")
            .field("ctrl_c", &self.ctrl_c_flag.load(Ordering::Relaxed))
            .finish()
    }
}

impl DoorShutdownHandle {
    /// Flags Ctrl-C and wakes all [`DoorLiveness::wait_closed`] waiters immediately.
    pub fn trigger_ctrl_c(&self) {
        self.ctrl_c_flag.store(true, Ordering::SeqCst);
        let _ = self.open_tx.send(false);
    }

    /// Signals door shutdown without setting the Ctrl-C flag.
    pub fn trigger_close(&self) {
        let _ = self.open_tx.send(false);
    }
}

/// Clonable handle for sending monotonic signed heartbeats concurrently with UI/CLI prompts.
#[derive(Clone)]
pub struct DoorHeartbeatHandle {
    client: RegistryClient,
    sk_auth: Ed25519SecretKey,
    group_id: GroupId,
    window_id: [u8; 16],
    seq: Arc<AtomicU64>,
    open_tx: watch::Sender<bool>,
}

impl fmt::Debug for DoorHeartbeatHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoorHeartbeatHandle")
            .field("group_id", &self.group_id)
            .field("window_id", &hex::encode(self.window_id))
            .field("seq", &self.seq.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl DoorHeartbeatHandle {
    /// Sends the next monotonic heartbeat (`seq = prev + 1`). Marks the door closed if the
    /// registry reports `closed == true` or returns an error.
    pub async fn tick(&self) -> anyhow::Result<DoorHeartbeatResponse> {
        let next_seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let hb = DoorHeartbeatPayload {
            group_id: self.group_id,
            window_id: self.window_id,
            seq: next_seq,
            timestamp_unix: unix_now_secs(),
        };
        match self.client.door_heartbeat(&self.sk_auth, &hb).await {
            Ok(resp) => {
                if resp.closed {
                    let _ = self.open_tx.send(false);
                }
                Ok(resp)
            }
            Err(err) => {
                let _ = self.open_tx.send(false);
                Err(err.into())
            }
        }
    }
}

fn decode_commitment_and_sealed_meta(knock: &DoorKnockView) -> anyhow::Result<([u8; 32], Vec<u8>)> {
    let commitment: [u8; 32] = hex::decode(&knock.commitment_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid commitment length"))?;
    let sealed_meta_cbor = hex::decode(&knock.sealed_meta_cbor_hex)?;
    if sealed_meta_cbor.is_empty() {
        bail!("empty sealed_meta_cbor");
    }
    Ok((commitment, sealed_meta_cbor))
}

/// Non-interactive Timed Door protocol session.
///
/// Safe to share across `hogman open` and the `hogman terminal` TUI without duplicating
/// cryptographic, liveness, or Layer-0 commit logic.
pub struct DoorSession {
    client: RegistryClient,
    rec: PenClientRecord,
    state: AuthorityState,
    hydrated: HydratedDirectory,
    opener_kind: DoorOpenerKind,
    sk_auth: Ed25519SecretKey,
    sk_transport: Ed25519SecretKey,
    door_kem_kp: HybridKemKeyPair,
    window_id: [u8; 16],
    door_code: String,
    max_duration_secs: Option<u64>,
    hard_expires_at_unix: Option<i64>,
    max_knocks: u32,
    heartbeat_seq: Arc<AtomicU64>,
    pinned_knocks: HashMap<String, PinnedKnock>,
    handled_knocks: BTreeSet<String>,
    open_tx: watch::Sender<bool>,
    liveness: DoorLiveness,
    closed: bool,
}

impl fmt::Debug for DoorSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoorSession")
            .field("group_id", &self.rec.group_id)
            .field("pen_slug", &self.rec.pen_slug)
            .field("door_code", &self.door_code)
            .field("window_id", &hex::encode(self.window_id))
            .field("opener_kind", &self.opener_kind)
            .field("max_duration_secs", &self.max_duration_secs)
            .field("hard_expires_at_unix", &self.hard_expires_at_unix)
            .field("max_knocks", &self.max_knocks)
            .field("pinned_knocks", &self.pinned_knocks.len())
            .field("handled_knocks", &self.handled_knocks.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl DoorSession {
    /// Syncs authority state, validates opener role (and `owner_ek` commitment for member doors),
    /// signs and opens a fresh Timed Door window on the registry.
    pub async fn open(
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
        client: RegistryClient,
        rec: PenClientRecord,
        max_duration_secs: Option<u64>,
    ) -> anyhow::Result<Self> {
        let master_seed = load_or_init_master_seed(keychain)?;
        let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
        let owner_sk_opt = load_owner_secret_key_opt(keychain, rec.group_id)?;

        let (state, _) = sync_authority_state_from_registry(
            store,
            &client,
            owner_sk_opt.as_ref().unwrap_or(&sk_transport),
            &rec.group_id,
        )
        .await?;
        if state.is_frozen() {
            bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
        }
        if state.is_pending_delete() {
            bail!(
                "pen '{}' is pending deletion; cancel deletion before opening a door",
                rec.pen_slug
            );
        }

        let opener_kind = match owner_sk_opt {
            Some(ref sk_o) if sk_o.public_key() == state.pk_owner() => DoorOpenerKind::Owner,
            _ => {
                if !state
                    .active_devices()
                    .contains_key(&sk_transport.public_key())
                {
                    bail!(
                        "this device is not an active member of pen '{}'",
                        rec.pen_slug
                    );
                }
                DoorOpenerKind::Member
            }
        };
        let sk_auth = match opener_kind {
            DoorOpenerKind::Owner => owner_sk_opt.as_ref().expect("checked above").clone(),
            DoorOpenerKind::Member => sk_transport.clone(),
        };

        let hydrated =
            load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_auth).await?;

        // Member doors require a valid Layer-0-committed owner_ek so we can emit SealedDeviceAddEnvelope v2.
        if opener_kind == DoorOpenerKind::Member {
            let Some(expected_ek_hash) = state.owner_ek_hash() else {
                bail!(
                    "pen '{}' has not committed an owner encryption key yet; ask the pen owner to run `hogman sync` or `hogman open` directly",
                    rec.pen_slug
                );
            };
            let Some(ref dir_ek) = hydrated.snapshot.owner_ek else {
                bail!(
                    "pen '{}' directory is missing owner_ek; ask the pen owner to run `hogman sync`",
                    rec.pen_slug
                );
            };
            let actual = compute_owner_ek_hash(dir_ek)?;
            if !bool::from(actual.ct_eq(expected_ek_hash)) {
                bail!("directory owner_ek does not match Layer-0 owner_ek_hash commitment");
            }
        }

        let door_kem_kp = HybridKemKeyPair::generate()?;
        let window_id: [u8; 16] = random_bytes()?;
        let nonce: [u8; 16] = random_bytes()?;
        let now_unix = unix_now_secs();
        let open_payload = build_open_door_payload(
            &state,
            opener_kind,
            sk_auth.public_key(),
            sk_transport.public_key(),
            door_kem_kp.public_key()?,
            window_id,
            nonce,
            now_unix,
            max_duration_secs,
        );

        let open_resp = client.open_door(&sk_auth, &open_payload).await?;
        if let Err(err) =
            validate_open_door_response(&open_resp.door_code, &open_resp.window_id_hex, &window_id)
        {
            let close_payload = CloseDoorPayload {
                group_id: rec.group_id,
                window_id,
                timestamp_unix: unix_now_secs(),
            };
            let _ = client.close_door(&sk_auth, &close_payload).await;
            return Err(err);
        }

        let (open_tx, open_rx) = watch::channel(true);
        let ctrl_c_flag = Arc::new(AtomicBool::new(false));
        let deadline =
            max_duration_secs.map(|s| tokio::time::Instant::now() + Duration::from_secs(s));
        let liveness = DoorLiveness {
            open_rx,
            ctrl_c_flag,
            deadline,
        };

        Ok(Self {
            client,
            rec,
            state,
            hydrated,
            opener_kind,
            sk_auth,
            sk_transport,
            door_kem_kp,
            window_id,
            door_code: open_resp.door_code,
            max_duration_secs,
            hard_expires_at_unix: open_resp.hard_expires_at_unix,
            max_knocks: open_resp.max_knocks.min(DOOR_MAX_LIFETIME_KNOCKS),
            heartbeat_seq: Arc::new(AtomicU64::new(0)),
            pinned_knocks: HashMap::new(),
            handled_knocks: BTreeSet::new(),
            open_tx,
            liveness,
            closed: false,
        })
    }

    /// Constructs a `DoorSession` from already-open state (used by unit tests with mock registries).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts_for_test(
        client: RegistryClient,
        rec: PenClientRecord,
        state: AuthorityState,
        hydrated: HydratedDirectory,
        opener_kind: DoorOpenerKind,
        sk_auth: Ed25519SecretKey,
        sk_transport: Ed25519SecretKey,
        door_kem_kp: HybridKemKeyPair,
        window_id: [u8; 16],
        door_code: String,
        liveness: DoorLiveness,
        open_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            client,
            rec,
            state,
            hydrated,
            opener_kind,
            sk_auth,
            sk_transport,
            door_kem_kp,
            window_id,
            door_code,
            max_duration_secs: None,
            hard_expires_at_unix: None,
            max_knocks: DOOR_MAX_LIFETIME_KNOCKS,
            heartbeat_seq: Arc::new(AtomicU64::new(0)),
            pinned_knocks: HashMap::new(),
            handled_knocks: BTreeSet::new(),
            open_tx,
            liveness,
            closed: false,
        }
    }

    pub fn group_id(&self) -> GroupId {
        self.rec.group_id
    }

    pub fn pen_slug(&self) -> &str {
        &self.rec.pen_slug
    }

    pub fn pen_apex(&self) -> &str {
        &self.rec.pen_apex
    }

    pub fn door_code(&self) -> &str {
        &self.door_code
    }

    pub fn window_id(&self) -> &[u8; 16] {
        &self.window_id
    }

    pub fn opener_kind(&self) -> DoorOpenerKind {
        self.opener_kind
    }

    pub fn max_duration_secs(&self) -> Option<u64> {
        self.max_duration_secs
    }

    pub fn hard_expires_at_unix(&self) -> Option<i64> {
        self.hard_expires_at_unix
    }

    pub fn max_knocks(&self) -> u32 {
        self.max_knocks
    }

    pub fn liveness(&self) -> &DoorLiveness {
        &self.liveness
    }

    pub fn state(&self) -> &AuthorityState {
        &self.state
    }

    pub fn is_closed(&self) -> bool {
        self.closed || !self.liveness.is_still_open()
    }

    pub fn pinned_knocks_count(&self) -> usize {
        self.pinned_knocks.len()
    }

    /// Signals Ctrl-C shutdown across all [`DoorLiveness`] clones.
    pub fn mark_ctrl_c(&self) {
        self.liveness.ctrl_c_flag.store(true, Ordering::SeqCst);
        let _ = self.open_tx.send(false);
    }

    /// Returns a clonable handle to trigger Ctrl-C or shutdown from a background signal task.
    pub fn shutdown_handle(&self) -> DoorShutdownHandle {
        DoorShutdownHandle {
            open_tx: self.open_tx.clone(),
            ctrl_c_flag: Arc::clone(&self.liveness.ctrl_c_flag),
        }
    }

    /// Marks the local door liveness watch closed without sending a registry close request yet.
    pub fn mark_closed(&self) {
        let _ = self.open_tx.send(false);
    }

    /// Returns a clonable handle that shares this session's monotonic heartbeat sequence counter.
    pub fn heartbeat_handle(&self) -> DoorHeartbeatHandle {
        DoorHeartbeatHandle {
            client: self.client.clone(),
            sk_auth: self.sk_auth.clone(),
            group_id: self.rec.group_id,
            window_id: self.window_id,
            seq: Arc::clone(&self.heartbeat_seq),
            open_tx: self.open_tx.clone(),
        }
    }

    /// Sends the next monotonic signed heartbeat extending the door's rolling lease (`<= 60s`).
    pub async fn heartbeat(&self) -> anyhow::Result<DoorHeartbeatResponse> {
        self.heartbeat_handle().tick().await
    }

    /// Polls active knocks from the registry and advances the opener state machine.
    pub async fn poll_knocks(
        &mut self,
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
    ) -> anyhow::Result<DoorPollBatch> {
        if !self.liveness.is_still_open() {
            return Ok(DoorPollBatch {
                events: Vec::new(),
                close_reason: Some(self.liveness.closed_reason()),
                poll_error: None,
            });
        }
        let knocks = match self
            .client
            .list_door_knocks(&self.sk_auth, &self.rec.group_id, &self.window_id)
            .await
        {
            Ok(k) => k,
            Err(err) => {
                let _ = self.open_tx.send(false);
                return Ok(DoorPollBatch {
                    events: Vec::new(),
                    close_reason: Some("door no longer open"),
                    poll_error: Some(err.to_string()),
                });
            }
        };
        self.process_knocks(store, keychain, knocks).await
    }

    /// Processes a batch of knocks returned by the registry, enforcing the lifetime 10-knock cap,
    /// pinning one `n_o` per knock ID, issuing challenges, and verifying revealed knocks.
    pub async fn process_knocks(
        &mut self,
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
        knocks: Vec<DoorKnockView>,
    ) -> anyhow::Result<DoorPollBatch> {
        let max_knocks = DOOR_MAX_LIFETIME_KNOCKS as usize;
        let over_single_poll_cap = knocks.len() > max_knocks;
        let mut events = Vec::new();

        for knock in knocks.into_iter().take(max_knocks) {
            if !is_valid_knock_id_hex(&knock.knock_id_hex) {
                events.push(DoorEvent::KnockIgnored {
                    knock_id_hex: knock.knock_id_hex,
                    reason: "Ignoring knock with malformed knock_id".to_owned(),
                });
                continue;
            }
            if self.handled_knocks.contains(&knock.knock_id_hex) {
                continue;
            }

            let now_mono = tokio::time::Instant::now();
            let now_unix = current_unix_secs_u64();

            // Enforce lifetime cap on total distinct knock_ids ever seen/recorded (`B2`).
            if !self.pinned_knocks.contains_key(&knock.knock_id_hex)
                && self.pinned_knocks.len() >= max_knocks
            {
                return Ok(DoorPollBatch {
                    events,
                    close_reason: Some("door knock lifetime cap reached"),
                    poll_error: None,
                });
            }

            match knock.state.as_str() {
                "committed" => {
                    if let Some(ev) = self
                        .challenge_committed_knock(&knock, now_mono, now_unix)
                        .await?
                    {
                        events.push(ev);
                    }
                }
                "waiting_approval" => {
                    let ev = self
                        .challenge_and_compute_sas(store, keychain, &knock)
                        .await?;
                    events.push(ev);
                }
                "approved" | "rejected" | "pending_owner_approval" | "expired" => {
                    if !self.pinned_knocks.contains_key(&knock.knock_id_hex) {
                        let n_o: [u8; 32] = random_bytes()?;
                        self.pinned_knocks.insert(
                            knock.knock_id_hex.clone(),
                            PinnedKnock {
                                n_o,
                                commitment: [0u8; 32],
                                sealed_meta_cbor: Vec::new(),
                                first_seen: now_mono,
                                first_seen_unix: now_unix,
                                expires_at: 0,
                                challenge_attempts: 0,
                                challenged: false,
                                abandoned: true,
                            },
                        );
                    }
                    self.handled_knocks.insert(knock.knock_id_hex.clone());
                }
                _ => {}
            }
        }

        if over_single_poll_cap {
            return Ok(DoorPollBatch {
                events,
                close_reason: Some("door knock lifetime cap reached"),
                poll_error: None,
            });
        }

        if self.pinned_knocks.len() >= max_knocks
            && self
                .pinned_knocks
                .iter()
                .all(|(id, pk)| pk.abandoned || self.handled_knocks.contains(id))
        {
            return Ok(DoorPollBatch {
                events,
                close_reason: Some("door knock lifetime cap reached"),
                poll_error: None,
            });
        }

        Ok(DoorPollBatch {
            events,
            close_reason: None,
            poll_error: None,
        })
    }

    async fn challenge_committed_knock(
        &mut self,
        knock: &DoorKnockView,
        now_mono: tokio::time::Instant,
        now_unix: u64,
    ) -> anyhow::Result<Option<DoorEvent>> {
        if !self.pinned_knocks.contains_key(&knock.knock_id_hex) {
            let Ok((commitment, sealed_meta_cbor)) = decode_commitment_and_sealed_meta(knock)
            else {
                let n_o: [u8; 32] = random_bytes()?;
                self.pinned_knocks.insert(
                    knock.knock_id_hex.clone(),
                    PinnedKnock {
                        n_o,
                        commitment: [0u8; 32],
                        sealed_meta_cbor: Vec::new(),
                        first_seen: now_mono,
                        first_seen_unix: now_unix,
                        expires_at: 0,
                        challenge_attempts: 0,
                        challenged: false,
                        abandoned: true,
                    },
                );
                self.handled_knocks.insert(knock.knock_id_hex.clone());
                return Ok(None);
            };
            let n_o: [u8; 32] = random_bytes()?;
            let expires_at = clamp_knock_expires_at(knock.expires_at_unix, now_unix);
            let already_expired = now_unix >= expires_at;
            // Store PinnedKnock BEFORE calling challenge_door_knock (`B1`, `B2`).
            self.pinned_knocks.insert(
                knock.knock_id_hex.clone(),
                PinnedKnock {
                    n_o,
                    commitment,
                    sealed_meta_cbor,
                    first_seen: now_mono,
                    first_seen_unix: now_unix,
                    expires_at,
                    challenge_attempts: 0,
                    challenged: false,
                    abandoned: already_expired,
                },
            );
            if already_expired {
                self.handled_knocks.insert(knock.knock_id_hex.clone());
                return Ok(None);
            }
        }

        let pinned = self
            .pinned_knocks
            .get_mut(&knock.knock_id_hex)
            .expect("inserted above");
        if pinned.abandoned || pinned.challenged {
            return Ok(None);
        }
        if pinned.is_expired(now_mono, now_unix) {
            pinned.abandoned = true;
            self.handled_knocks.insert(knock.knock_id_hex.clone());
            return Ok(None);
        }
        // Verify the registry has not mutated (C, sealed_meta_cbor) even before reveal.
        match decode_commitment_and_sealed_meta(knock) {
            Ok((c, sm))
                if bool::from(c.ct_eq(&pinned.commitment))
                    && bool::from(sm.as_slice().ct_eq(&pinned.sealed_meta_cbor)) => {}
            _ => {
                pinned.abandoned = true;
                self.handled_knocks.insert(knock.knock_id_hex.clone());
                let _ = self
                    .client
                    .resolve_door_knock(
                        &self.sk_auth,
                        &self.rec.group_id,
                        &self.window_id,
                        &knock.knock_id_hex,
                        "rejected",
                        Some("commitment or metadata tampered"),
                        None,
                        None,
                        &[],
                        None,
                    )
                    .await;
                return Ok(Some(DoorEvent::KnockAutoRejected {
                    knock_id_hex: knock.knock_id_hex.clone(),
                    reason: "commitment or sealed_meta changed before reveal".to_owned(),
                }));
            }
        }
        if pinned.challenge_attempts >= MAX_CHALLENGE_ATTEMPTS {
            pinned.abandoned = true;
            self.handled_knocks.insert(knock.knock_id_hex.clone());
            return Ok(None);
        }
        // Always retry with the exact same pinned n_o — NEVER re-roll (`B2`).
        pinned.challenge_attempts += 1;
        let attempt = pinned.challenge_attempts;
        let n_o = pinned.n_o;
        match self
            .client
            .challenge_door_knock(
                &self.sk_auth,
                &self.rec.group_id,
                &self.window_id,
                &knock.knock_id_hex,
                &n_o,
            )
            .await
        {
            Ok(()) => {
                if let Some(p) = self.pinned_knocks.get_mut(&knock.knock_id_hex) {
                    p.challenged = true;
                }
                Ok(None)
            }
            Err(err) => {
                if attempt >= MAX_CHALLENGE_ATTEMPTS {
                    if let Some(p) = self.pinned_knocks.get_mut(&knock.knock_id_hex) {
                        p.abandoned = true;
                    }
                    self.handled_knocks.insert(knock.knock_id_hex.clone());
                }
                Ok(Some(DoorEvent::ChallengeFailed {
                    knock_id_hex: knock.knock_id_hex.clone(),
                    attempt,
                    max_attempts: MAX_CHALLENGE_ATTEMPTS,
                    error: err.to_string(),
                }))
            }
        }
    }

    /// Verifies a revealed knock (`waiting_approval`) against its challenge-time pin, checks
    /// commit-then-reveal PoPs, unseals ONLY `pinned.sealed_meta_cbor`, refreshes Layer-0 and
    /// directory state, classifies handle/device-name collisions, and computes the 6-digit SAS.
    pub async fn challenge_and_compute_sas(
        &mut self,
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
        knock: &DoorKnockView,
    ) -> anyhow::Result<DoorEvent> {
        let now_mono = tokio::time::Instant::now();
        let now_unix = current_unix_secs_u64();

        let Some(pinned) = self.pinned_knocks.get(&knock.knock_id_hex).cloned() else {
            // Never accept a reveal for a knock we did not pin at challenge time (`B1`).
            let n_o: [u8; 32] = random_bytes()?;
            self.pinned_knocks.insert(
                knock.knock_id_hex.clone(),
                PinnedKnock {
                    n_o,
                    commitment: [0u8; 32],
                    sealed_meta_cbor: Vec::new(),
                    first_seen: now_mono,
                    first_seen_unix: now_unix,
                    expires_at: 0,
                    challenge_attempts: 0,
                    challenged: false,
                    abandoned: true,
                },
            );
            self.handled_knocks.insert(knock.knock_id_hex.clone());
            let _ = self
                .client
                .resolve_door_knock(
                    &self.sk_auth,
                    &self.rec.group_id,
                    &self.window_id,
                    &knock.knock_id_hex,
                    "rejected",
                    Some("knock was not challenged by opener"),
                    None,
                    None,
                    &[],
                    None,
                )
                .await;
            return Ok(DoorEvent::KnockAutoRejected {
                knock_id_hex: knock.knock_id_hex.clone(),
                reason: "reveal arrived without prior pinned challenge".to_owned(),
            });
        };

        if pinned.abandoned || !pinned.challenged {
            return Ok(DoorEvent::KnockIgnored {
                knock_id_hex: knock.knock_id_hex.clone(),
                reason: "knock abandoned or not yet challenged".to_owned(),
            });
        }

        self.handled_knocks.insert(knock.knock_id_hex.clone());
        if pinned.is_expired(now_mono, now_unix) {
            if let Some(entry) = self.pinned_knocks.get_mut(&knock.knock_id_hex) {
                entry.abandoned = true;
            }
            let msg = "knock expired before approval; please re-run `hogman join`";
            let _ = self
                .client
                .resolve_door_knock(
                    &self.sk_auth,
                    &self.rec.group_id,
                    &self.window_id,
                    &knock.knock_id_hex,
                    "rejected",
                    Some(msg),
                    None,
                    None,
                    &[],
                    None,
                )
                .await;
            return Ok(DoorEvent::KnockAutoRejected {
                knock_id_hex: knock.knock_id_hex.clone(),
                reason: msg.to_owned(),
            });
        }

        match self
            .verify_revealed_knock(store, keychain, knock, &pinned)
            .await
        {
            Ok(Ok(verified)) => Ok(DoorEvent::KnockReady(Box::new(verified))),
            Ok(Err(auto_reject_msg)) => {
                let _ = self
                    .client
                    .resolve_door_knock(
                        &self.sk_auth,
                        &self.rec.group_id,
                        &self.window_id,
                        &knock.knock_id_hex,
                        "rejected",
                        Some(&auto_reject_msg),
                        None,
                        None,
                        &[],
                        None,
                    )
                    .await;
                Ok(DoorEvent::KnockAutoRejected {
                    knock_id_hex: knock.knock_id_hex.clone(),
                    reason: auto_reject_msg,
                })
            }
            Err(err) => {
                let _ = self
                    .client
                    .resolve_door_knock(
                        &self.sk_auth,
                        &self.rec.group_id,
                        &self.window_id,
                        &knock.knock_id_hex,
                        "rejected",
                        Some("verification failed or rejected by opener"),
                        None,
                        None,
                        &[],
                        None,
                    )
                    .await;
                Ok(DoorEvent::KnockAutoRejected {
                    knock_id_hex: knock.knock_id_hex.clone(),
                    reason: err.to_string(),
                })
            }
        }
    }

    async fn verify_revealed_knock(
        &mut self,
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
        knock: &DoorKnockView,
        pinned: &PinnedKnock,
    ) -> anyhow::Result<Result<VerifiedDoorKnock, String>> {
        if !is_valid_knock_id_hex(&knock.knock_id_hex) {
            bail!("invalid knock_id format");
        }
        if pinned.abandoned || !pinned.challenged {
            bail!("knock was not pinned at challenge time");
        }
        let knock_id_arr: [u8; 16] = hex::decode(&knock.knock_id_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid knock_id length"))?;
        let (listed_commitment, listed_sealed_meta_cbor) =
            decode_commitment_and_sealed_meta(knock)?;

        // B1: Constant-time verify that listing's (C, sealed_meta_cbor) match challenge-time pin.
        if !bool::from(listed_commitment.ct_eq(&pinned.commitment)) {
            bail!("knock commitment changed after challenge (possible MITM)");
        }
        if !bool::from(
            listed_sealed_meta_cbor
                .as_slice()
                .ct_eq(&pinned.sealed_meta_cbor),
        ) {
            bail!("knock sealed metadata changed after challenge (possible MITM)");
        }
        if let Some(ref listed_n_o_hex) = knock.n_opener_hex {
            let listed_n_o: [u8; 32] = hex::decode(listed_n_o_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid n_opener length"))?;
            if !bool::from(listed_n_o.ct_eq(&pinned.n_o)) {
                bail!("knock n_opener mismatch against pinned challenge nonce");
            }
        }

        let pk_joiner = Ed25519PublicKey::from_hex(
            knock
                .pk_joiner_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing pk_joiner"))?,
        )?;
        let kem_cbor = hex::decode(
            knock
                .joiner_kem_pub_cbor_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing joiner_kem_pub"))?,
        )?;
        let joiner_kem_pub = HybridKemPublicKey::from_canonical_cbor(&kem_cbor)?;
        let n_j: [u8; 32] = hex::decode(
            knock
                .n_j_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing n_j"))?,
        )?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid n_j length"))?;
        let pop_sig = Ed25519Signature(
            hex::decode(
                knock
                    .pop_sig_hex
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing pop_sig"))?,
            )?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid pop_sig length"))?,
        );
        let device_pop = DeviceKeyPop {
            signature: Ed25519Signature(
                hex::decode(
                    knock
                        .device_pop_sig_hex
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("missing device_pop_sig"))?,
                )?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid device_pop_sig length"))?,
            ),
        };

        // B1 + S1: Verify commit-then-reveal binding over pinned.sealed_meta_cbor + PoPs.
        let expected_c = compute_door_knock_commitment(
            &pk_joiner,
            &joiner_kem_pub,
            &n_j,
            &pinned.sealed_meta_cbor,
        )?;
        if !bool::from(expected_c.ct_eq(&pinned.commitment)) {
            bail!("knock commitment mismatch (possible MITM)");
        }
        verify_door_knock_pop(
            &pk_joiner,
            &self.window_id,
            &knock_id_arr,
            &pinned.commitment,
            &pop_sig,
        )?;
        verify_device_pop(&pk_joiner, &self.rec.group_id, &joiner_kem_pub, &device_pop)?;

        // B1: Unseal ONLY `&pinned.sealed_meta_cbor`.
        let sealed_meta = SealedDoorKnockMeta::from_canonical_cbor(&pinned.sealed_meta_cbor)?;
        let meta = open_door_knock_meta(
            &sealed_meta,
            &self.door_kem_kp,
            &self.rec.group_id,
            &self.window_id,
            &knock_id_arr,
        )?;
        let norm_device_name = normalize_and_validate_device_name(&meta.device_name)?;
        let meta_hash = compute_door_knock_meta_hash(&meta)?;
        let norm_knock_handle = normalize_member_handle(&meta.handle)?;

        // Refresh Layer-0 state and re-hydrate encrypted directory before deciding (`S2`).
        let (fresh_state, _) = sync_authority_state_from_registry(
            store,
            &self.client,
            &self.sk_auth,
            &self.rec.group_id,
        )
        .await?;
        self.state = fresh_state;
        if self.state.active_devices().contains_key(&pk_joiner)
            || self.state.revoked_pubkeys().contains(&pk_joiner)
        {
            bail!("device key is already enrolled or revoked");
        }
        self.hydrated = load_or_hydrate_directory(
            store,
            keychain,
            &self.state,
            Some(&self.client),
            &self.sk_auth,
        )
        .await?;

        let owner_ek_hash = self.state.owner_ek_hash().copied().unwrap_or([0u8; 32]);
        let (transcript_hash, sas_code) = compute_door_sas(&DoorSasInput {
            genesis_hash: self.state.genesis_hash(),
            pk_owner: self.state.pk_owner(),
            owner_epoch: self.state.owner_epoch(),
            owner_ek_hash,
            window_id: self.window_id,
            pk_opener_device: self.sk_transport.public_key(),
            pk_joiner,
            joiner_kem_pub: joiner_kem_pub.clone(),
            n_opener: pinned.n_o,
            n_j,
            meta_hash,
        })?;
        let sas_formatted = format_verify_code(sas_code);

        let kind = match self.opener_kind {
            DoorOpenerKind::Owner => {
                let active_handles =
                    collect_active_member_handles(&self.hydrated.snapshot, &self.state);
                let owner_handle = self
                    .hydrated
                    .snapshot
                    .members
                    .get(&self.sk_transport.public_key())
                    .or_else(|| self.hydrated.snapshot.members.get(&self.state.pk_owner()))
                    .and_then(|m| normalize_member_handle(&m.handle).ok());
                match classify_owner_door_handle(
                    &norm_knock_handle,
                    owner_handle.as_deref(),
                    &active_handles,
                ) {
                    OwnerDoorHandleCase::OtherMemberCollision => {
                        return Ok(Err(
                            "handle taken: pick another, or have them run hogman open on one of their existing devices".to_owned(),
                        ));
                    }
                    OwnerDoorHandleCase::OwnerOwnDevice => {
                        if member_has_device_name_collision(
                            &self.state,
                            &self.hydrated.snapshot,
                            &norm_knock_handle,
                            &norm_device_name,
                        ) {
                            return Ok(Err(format!(
                                "member '{norm_knock_handle}' already has an active device named '{norm_device_name}'; re-run with a different --device-name"
                            )));
                        }
                        PendingKnockKind::OwnerOwnDevice
                    }
                    OwnerDoorHandleCase::NewMember => PendingKnockKind::OwnerNewMember,
                }
            }
            DoorOpenerKind::Member => {
                let owner_handle_norm = self
                    .hydrated
                    .snapshot
                    .members
                    .get(&self.state.pk_owner())
                    .and_then(|m| normalize_member_handle(&m.handle).ok());
                let opener_handle_norm = self
                    .hydrated
                    .snapshot
                    .members
                    .get(&self.sk_transport.public_key())
                    .and_then(|m| normalize_member_handle(&m.handle).ok());
                if norm_knock_handle != DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER {
                    let target_handle = owner_handle_norm
                        .as_deref()
                        .filter(|oh| *oh == norm_knock_handle)
                        .or_else(|| {
                            opener_handle_norm
                                .as_deref()
                                .filter(|oh| *oh == norm_knock_handle)
                        })
                        .unwrap_or(norm_knock_handle.as_str());
                    return Ok(Err(format!(
                        "this device does not hold the pen owner key and cannot enroll '{target_handle}' via a member door; open the door on your owner device or use `hogman invite --for {target_handle}`"
                    )));
                }
                if let Some(ref own_handle) = opener_handle_norm
                    && member_has_device_name_collision(
                        &self.state,
                        &self.hydrated.snapshot,
                        own_handle,
                        &norm_device_name,
                    )
                {
                    return Ok(Err(format!(
                        "member '{own_handle}' already has an active device named '{norm_device_name}'; re-run with a different --device-name"
                    )));
                }
                PendingKnockKind::MemberOwnDevice
            }
        };

        Ok(Ok(VerifiedDoorKnock {
            knock_id_hex: knock.knock_id_hex.clone(),
            kind,
            norm_handle: norm_knock_handle,
            raw_handle: meta.handle,
            device_name: norm_device_name,
            sas_code,
            sas_formatted,
            transcript_hash,
            expires_at_unix: pinned.expires_at,
            pk_joiner,
            joiner_kem_pub,
            device_pop,
            pinned: pinned.clone(),
        }))
    }

    /// Approves a verified knock after explicit user confirmation.
    ///
    /// Re-verifies Layer-0 state, handle/device collisions, door liveness, and the 30-second
    /// commit TTL margin right before appending `AddDevice` or submitting a v2 envelope.
    /// Never sends `"rejected"` after Layer-0 `AddDevice` append succeeds.
    pub async fn resolve_approve(
        &mut self,
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
        verified: &VerifiedDoorKnock,
    ) -> anyhow::Result<ResolveKnockOutcome> {
        let mut committed_to_layer0 = false;
        let res = self
            .resolve_approve_inner(store, keychain, verified, &mut committed_to_layer0)
            .await;
        match res {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                if committed_to_layer0 {
                    Ok(ResolveKnockOutcome::CommittedWithError {
                        error: err.to_string(),
                    })
                } else {
                    let _ = self
                        .resolve_reject(
                            &verified.knock_id_hex,
                            "verification failed or rejected by opener",
                        )
                        .await;
                    Err(err)
                }
            }
        }
    }

    async fn resolve_approve_inner(
        &mut self,
        store: &mut ClientStore,
        keychain: &LocalFileKeychain,
        verified: &VerifiedDoorKnock,
        committed_to_layer0: &mut bool,
    ) -> anyhow::Result<ResolveKnockOutcome> {
        match self.opener_kind {
            DoorOpenerKind::Owner => {
                // S2: Re-refresh Layer-0 + encrypted directory before AddDevice + publish
                // so mid-door added members are never collided with or dropped.
                let (commit_state, _) = sync_authority_state_from_registry(
                    store,
                    &self.client,
                    &self.sk_auth,
                    &self.rec.group_id,
                )
                .await?;
                self.state = commit_state;
                if self
                    .state
                    .active_devices()
                    .contains_key(&verified.pk_joiner)
                    || self.state.revoked_pubkeys().contains(&verified.pk_joiner)
                {
                    bail!("device key is already enrolled or revoked");
                }
                self.hydrated = load_or_hydrate_directory(
                    store,
                    keychain,
                    &self.state,
                    Some(&self.client),
                    &self.sk_auth,
                )
                .await?;
                let fresh_active_handles =
                    collect_active_member_handles(&self.hydrated.snapshot, &self.state);
                let fresh_owner_handle = self
                    .hydrated
                    .snapshot
                    .members
                    .get(&self.sk_transport.public_key())
                    .or_else(|| self.hydrated.snapshot.members.get(&self.state.pk_owner()))
                    .and_then(|m| normalize_member_handle(&m.handle).ok());
                let fresh_case = classify_owner_door_handle(
                    &verified.norm_handle,
                    fresh_owner_handle.as_deref(),
                    &fresh_active_handles,
                );
                if matches!(fresh_case, OwnerDoorHandleCase::OtherMemberCollision) {
                    let msg = "handle taken: pick another, or have them run hogman open on one of their existing devices".to_owned();
                    self.resolve_reject(&verified.knock_id_hex, &msg).await?;
                    return Ok(ResolveKnockOutcome::Rejected { reason: msg });
                }
                if member_has_device_name_collision(
                    &self.state,
                    &self.hydrated.snapshot,
                    &verified.norm_handle,
                    &verified.device_name,
                ) {
                    let msg = format!(
                        "member '{}' already has an active device named '{}'; re-run with a different --device-name",
                        verified.norm_handle, verified.device_name
                    );
                    self.resolve_reject(&verified.knock_id_hex, &msg).await?;
                    return Ok(ResolveKnockOutcome::Rejected { reason: msg });
                }

                let gmk = load_verified_pen_gmk(keychain, &self.state)?;
                let device_wrap = wrap_gmk(
                    &gmk,
                    &verified.joiner_kem_pub,
                    &self.rec.group_id,
                    self.state.owner_epoch(),
                    self.state.gmk_epoch(),
                    &verified.pk_joiner,
                )?;
                let add_entry = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id: self.rec.group_id,
                    seq: self.state.head_seq() + 1,
                    prev_hash: self.state.head_hash(),
                    owner_epoch: self.state.owner_epoch(),
                    recovery_epoch: self.state.recovery_epoch(),
                    author: self.sk_auth.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: Some(device_wrap.wrap_alg),
                    op: LogOp::AddDevice(Box::new(AddDeviceOp {
                        device_pubkey: verified.pk_joiner,
                        device_key_alg: SigAlg::Ed25519,
                        device_ek: verified.joiner_kem_pub.clone(),
                        device_pop: verified.device_pop,
                        is_host: false,
                        device_wrap,
                    })),
                }
                .sign(&self.sk_auth)?;

                // S4: Re-check door deadline & heartbeat/Ctrl-C liveness immediately before committing AddDevice.
                if !self.liveness.is_still_open() {
                    let msg = "door closed or expired before approval completed; please re-run `hogman join`";
                    let _ = self.resolve_reject(&verified.knock_id_hex, msg).await;
                    return Ok(ResolveKnockOutcome::DoorClosed {
                        reason: self.liveness.closed_reason(),
                    });
                }

                // S5: Require >= DOOR_COMMIT_TTL_MARGIN_SECS remaining immediately before committing AddDevice.
                if !verified
                    .pinned
                    .has_commit_margin(tokio::time::Instant::now(), current_unix_secs_u64())
                {
                    let msg = format!(
                        "knock is too close to expiry (<{DOOR_COMMIT_TTL_MARGIN_SECS}s remaining); please re-run `hogman join`"
                    );
                    let _ = self.resolve_reject(&verified.knock_id_hex, &msg).await;
                    return Ok(ResolveKnockOutcome::Rejected { reason: msg });
                }

                self.state.apply_entry(add_entry.clone(), None)?;
                store.persist_pending_op(&add_entry)?;
                self.client
                    .append_entry(&self.sk_auth, &self.rec.group_id, &add_entry, None, &[])
                    .await?;
                // Layer-0 commit succeeded: NEVER send "rejected" on any subsequent error.
                *committed_to_layer0 = true;

                let mut warnings = Vec::new();
                if let Err(err) = store.clear_pending_op(&self.rec.group_id, add_entry.body.seq) {
                    warnings.push(format!("Warning: failed clearing pending op: {err}"));
                }

                self.hydrated.snapshot.members.insert(
                    verified.pk_joiner,
                    MemberProfile {
                        handle: verified.norm_handle.clone(),
                        device_name: verified.device_name.clone(),
                    },
                );
                let mut published_dir_seq: Option<u64> = None;
                let mut last_dir_err = None;
                for attempt in 0..=POST_APPEND_MAX_RETRIES {
                    if attempt > 0 {
                        tokio::time::sleep(POST_APPEND_RETRY_DELAY).await;
                    }
                    match publish_directory_with_state(
                        store,
                        keychain,
                        &self.state,
                        Some(&self.client),
                        &self.sk_auth,
                        self.hydrated.snapshot.clone(),
                        self.hydrated.dir_seq,
                    )
                    .await
                    {
                        Ok(published) => {
                            self.hydrated.dir_seq = published.dir_seq;
                            published_dir_seq = Some(published.dir_seq);
                            last_dir_err = None;
                            break;
                        }
                        Err(err) => {
                            last_dir_err = Some(err);
                        }
                    }
                }
                if let Some(err) = last_dir_err {
                    warnings.push(format!(
                        "Warning: failed publishing updated directory snapshot: {err}"
                    ));
                }

                if let Err(err) = store.save_pen_authority_log(&self.state) {
                    warnings.push(format!("Warning: failed saving local authority log: {err}"));
                }
                if let Err(err) = store.mutate_pen_atomic(&self.rec.group_id, |r| {
                    r.record_verified_authority_head(&self.state);
                    if let Some(dir_seq) = published_dir_seq {
                        r.directory = Some(self.hydrated.snapshot.clone());
                        r.directory_seq = dir_seq;
                    }
                    Ok(())
                }) {
                    warnings.push(format!("Warning: failed updating local pen record: {err}"));
                }

                let relay_urls: Vec<String> = self
                    .rec
                    .allowed_relay_urls
                    .iter()
                    .map(|u| u.to_string())
                    .collect();
                let mut last_resolve_err = None;
                for attempt in 0..=POST_APPEND_MAX_RETRIES {
                    if attempt > 0 {
                        tokio::time::sleep(POST_APPEND_RETRY_DELAY).await;
                    }
                    match self
                        .client
                        .resolve_door_knock(
                            &self.sk_auth,
                            &self.rec.group_id,
                            &self.window_id,
                            &verified.knock_id_hex,
                            "approved",
                            Some("approved"),
                            Some(&self.rec.pen_slug),
                            Some(&self.rec.pen_apex),
                            &relay_urls,
                            None,
                        )
                        .await
                    {
                        Ok(()) => {
                            last_resolve_err = None;
                            break;
                        }
                        Err(err) => {
                            last_resolve_err = Some(err);
                        }
                    }
                }
                if let Some(err) = last_resolve_err {
                    warnings.push(format!("Warning: failed resolving approved knock: {err}"));
                }

                Ok(ResolveKnockOutcome::Approved {
                    handle: verified.raw_handle.clone(),
                    device_name: verified.device_name.clone(),
                    post_append_warnings: warnings,
                })
            }
            DoorOpenerKind::Member => {
                let owner_ek = self
                    .hydrated
                    .snapshot
                    .owner_ek
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing owner_ek in directory"))?;
                let expected_ek_hash = self
                    .state
                    .owner_ek_hash()
                    .ok_or_else(|| anyhow::anyhow!("missing Layer-0 owner_ek_hash"))?;
                let actual_ek_hash = compute_owner_ek_hash(&owner_ek)?;
                if !bool::from(actual_ek_hash.ct_eq(expected_ek_hash)) {
                    bail!("directory owner_ek does not match Layer-0 owner_ek_hash commitment");
                }
                let invite_secret = InviteSecret::generate()?;
                let invite_id = InviteId::from_bytes(*invite_secret.invite_id().as_bytes());
                let submit_token_hash = invite_secret.submit_token().hash();
                let expires_at_unix =
                    unix_now_secs().saturating_add(DOOR_MEMBER_DEVICE_ADD_TTL_SECS as i64);
                let payload = DoorDeviceAddPayload {
                    pk_new_device: verified.pk_joiner,
                    new_kem_pub: verified.joiner_kem_pub.clone(),
                    device_name: verified.device_name.clone(),
                    door_transcript_hash: verified.transcript_hash,
                    device_pop: verified.device_pop,
                };
                let sealed_env = seal_door_device_add_envelope(
                    &payload,
                    &owner_ek,
                    expected_ek_hash,
                    self.rec.group_id,
                    self.state.owner_epoch(),
                    invite_id,
                    &self.sk_transport,
                    expires_at_unix,
                )?;

                // S4: Re-check door deadline & heartbeat/Ctrl-C liveness immediately before registering v2 envelope.
                if !self.liveness.is_still_open() {
                    let msg = "door closed or expired before approval completed; please re-run `hogman join`";
                    let _ = self.resolve_reject(&verified.knock_id_hex, msg).await;
                    return Ok(ResolveKnockOutcome::DoorClosed {
                        reason: self.liveness.closed_reason(),
                    });
                }

                // S5: Require >= DOOR_COMMIT_TTL_MARGIN_SECS remaining immediately before registering v2 envelope.
                if !verified
                    .pinned
                    .has_commit_margin(tokio::time::Instant::now(), current_unix_secs_u64())
                {
                    let msg = format!(
                        "knock is too close to expiry (<{DOOR_COMMIT_TTL_MARGIN_SECS}s remaining); please re-run `hogman join`"
                    );
                    let _ = self.resolve_reject(&verified.knock_id_hex, &msg).await;
                    return Ok(ResolveKnockOutcome::Rejected { reason: msg });
                }

                let reg_resp = self
                    .client
                    .register_door_device_add_invite(
                        &self.sk_transport,
                        &self.rec.group_id,
                        &invite_id,
                        &submit_token_hash,
                        DOOR_MEMBER_DEVICE_ADD_TTL_SECS,
                        &verified.pk_joiner,
                        &sealed_env,
                    )
                    .await?;
                let relay_urls: Vec<String> = self
                    .rec
                    .allowed_relay_urls
                    .iter()
                    .map(|u| u.to_string())
                    .collect();
                self.client
                    .resolve_door_knock(
                        &self.sk_auth,
                        &self.rec.group_id,
                        &self.window_id,
                        &verified.knock_id_hex,
                        "pending_owner_approval",
                        Some("vouched — waiting for pen owner to run `hogman approve`"),
                        Some(&self.rec.pen_slug),
                        Some(&self.rec.pen_apex),
                        &relay_urls,
                        Some(&reg_resp.invite_id),
                    )
                    .await?;
                Ok(ResolveKnockOutcome::PendingOwnerApproval {
                    device_name: verified.device_name.clone(),
                    invite_id_hex: reg_resp.invite_id,
                })
            }
        }
    }

    /// Rejects a knock on the registry with a human-readable reason.
    pub async fn resolve_reject(&self, knock_id_hex: &str, reason: &str) -> anyhow::Result<()> {
        self.client
            .resolve_door_knock(
                &self.sk_auth,
                &self.rec.group_id,
                &self.window_id,
                knock_id_hex,
                "rejected",
                Some(reason),
                None,
                None,
                &[],
                None,
            )
            .await
            .context("failed rejecting door knock")
    }

    /// Explicitly closes this Timed Door window on the registry (idempotent).
    pub async fn close(&mut self) -> anyhow::Result<()> {
        let _ = self.open_tx.send(false);
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let close_payload = CloseDoorPayload {
            group_id: self.rec.group_id,
            window_id: self.window_id,
            timestamp_unix: unix_now_secs(),
        };
        self.client
            .close_door(&self.sk_auth, &close_payload)
            .await
            .context("failed closing door")
    }

    #[cfg(test)]
    pub(crate) fn restore_tracking_for_test(
        &mut self,
        pinned_knocks: HashMap<String, PinnedKnock>,
        handled_knocks: BTreeSet<String>,
    ) {
        self.pinned_knocks = pinned_knocks;
        self.handled_knocks = handled_knocks;
    }

    #[cfg(test)]
    pub(crate) fn into_parts_for_test(
        self,
    ) -> (
        AuthorityState,
        HydratedDirectory,
        HashMap<String, PinnedKnock>,
        BTreeSet<String>,
    ) {
        (
            self.state,
            self.hydrated,
            self.pinned_knocks,
            self.handled_knocks,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_open_door_payload_omits_genesis_at_epoch1_and_sets_at_epoch2() {
        let orig_owner = Ed25519SecretKey::generate().unwrap();
        let new_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = hogman_dag::GeneratedRecoveryBundle::generate_for_genesis(
            &orig_owner.public_key(),
            hogman_dag::WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let orig_kem = HybridKemKeyPair::generate().unwrap();
        let orig_ek = orig_kem.public_key().unwrap();
        let new_kem = HybridKemKeyPair::generate().unwrap();
        let new_ek = new_kem.public_key().unwrap();
        let gmk1 = hogman_dag::Gmk::generate().unwrap();
        let gmk2 = hogman_dag::Gmk::generate().unwrap();
        let dir1 = DirectorySnapshot {
            pen_name: "Test".to_owned(),
            pen_slug: "test".to_owned(),
            owner_ek: Some(orig_ek.clone()),
            ..Default::default()
        };
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: hogman_dag::EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: orig_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
                pk_owner: orig_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: orig_owner.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: orig_ek.clone(),
                initial_device_pop: hogman_dag::sign_device_pop(&orig_owner, &gid, &orig_ek)
                    .unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &orig_ek,
                    &gid,
                    1,
                    1,
                    &orig_owner.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: hogman_dag::compute_key_commit(&gid, 1, 1, &gmk1),
                directory: hogman_dag::encrypt_directory(
                    &gmk1,
                    &gid,
                    1,
                    1,
                    1,
                    &orig_owner.public_key(),
                    &dir1,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: hogman_dag::WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(compute_owner_ek_hash(&orig_ek).unwrap()),
            })),
        }
        .sign(&orig_owner)
        .unwrap();
        let genesis_hash = genesis.entry_hash().unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let door_kp = HybridKemKeyPair::generate().unwrap();
        let p1_owner = build_open_door_payload(
            &state,
            DoorOpenerKind::Owner,
            orig_owner.public_key(),
            orig_owner.public_key(),
            door_kp.public_key().unwrap(),
            [0x11; 16],
            [0x22; 16],
            unix_now_secs(),
            Some(300),
        );
        assert_eq!(p1_owner.owner_epoch, 1);
        assert_eq!(p1_owner.genesis_pk_owner, None);
        assert_eq!(
            p1_owner.effective_genesis_pk_owner(),
            Some(orig_owner.public_key())
        );

        let p1_member = build_open_door_payload(
            &state,
            DoorOpenerKind::Member,
            orig_owner.public_key(),
            orig_owner.public_key(),
            door_kp.public_key().unwrap(),
            [0x12; 16],
            [0x23; 16],
            unix_now_secs(),
            Some(300),
        );
        assert_eq!(p1_member.owner_epoch, 1);
        assert_eq!(p1_member.genesis_pk_owner, None);
        assert_eq!(
            p1_member.effective_genesis_pk_owner(),
            Some(orig_owner.public_key())
        );

        let dir2 = DirectorySnapshot {
            pen_name: "Test".to_owned(),
            pen_slug: "test".to_owned(),
            owner_ek: Some(new_ek.clone()),
            ..Default::default()
        };
        let rot = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: genesis_hash,
            owner_epoch: 2,
            recovery_epoch: 1,
            author: rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(hogman_dag::RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: new_owner.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: 1,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: hogman_dag::compute_key_commit(&gid, 2, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &gid,
                    2,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: hogman_dag::encrypt_directory(
                    &gmk2,
                    &gid,
                    2,
                    2,
                    2,
                    &new_owner.public_key(),
                    &dir2,
                )
                .unwrap(),
                ns1_rotate_sig: hogman_dag::sign_acme_owner_rotate(
                    &rec_bundle.sk_recovery,
                    &gid,
                    2,
                    &new_owner.public_key(),
                ),
                freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    2,
                    1,
                    1,
                    *genesis_hash.as_bytes(),
                    unix_now_secs() - 30,
                )
                .unwrap(),
                owner_ek_hash: Some(compute_owner_ek_hash(&new_ek).unwrap()),
            })),
        }
        .sign(&rec_bundle.sk_recovery)
        .unwrap();
        state.apply_entry(rot, None).unwrap();

        let p2_owner = build_open_door_payload(
            &state,
            DoorOpenerKind::Owner,
            new_owner.public_key(),
            new_owner.public_key(),
            door_kp.public_key().unwrap(),
            [0x32; 16],
            [0x43; 16],
            unix_now_secs(),
            Some(300),
        );
        assert_eq!(p2_owner.owner_epoch, 2);
        assert_eq!(p2_owner.genesis_pk_owner, None);
        assert_eq!(p2_owner.effective_genesis_pk_owner(), None);

        let p2_member = build_open_door_payload(
            &state,
            DoorOpenerKind::Member,
            orig_owner.public_key(),
            orig_owner.public_key(),
            door_kp.public_key().unwrap(),
            [0x33; 16],
            [0x44; 16],
            unix_now_secs(),
            Some(300),
        );
        assert_eq!(p2_member.owner_epoch, 2);
        assert_eq!(p2_member.genesis_pk_owner, Some(orig_owner.public_key()));
        assert_eq!(
            p2_member.effective_genesis_pk_owner(),
            Some(orig_owner.public_key())
        );
    }

    #[test]
    fn revealed_device_name_rejects_zero_width_and_bidi() {
        for bad in [
            "laptop\u{200b}",
            "lap\u{202e}top",
            "laptop\n",
            "my laptop",
            "a".repeat(33).leak(),
        ] {
            assert!(
                normalize_and_validate_device_name(bad).is_err(),
                "expected device name {bad:?} to be rejected"
            );
            assert!(
                hogman_dag::DoorKnockMeta::validated("alice", bad).is_err(),
                "expected DoorKnockMeta with device name {bad:?} to be rejected"
            );
        }
        assert_eq!(
            normalize_and_validate_device_name("Laptop-1").unwrap(),
            "laptop-1"
        );
    }
}
