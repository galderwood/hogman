//! Unified PO Box onboarding operations (`open`, `knock`, `device add`, `approve`) — Draft v5.
//!
//! Security invariants:
//! - Never logs `hgd1.` door keys, `door_secret`, or raw secret material.
//! - Uses strict `hgd1.<door_id>.<payload_pin>.<door_secret>` parsing with no legacy fallback.
//! - Binds `door_secret` inside `door_drop_aad` via `hogman_dag::pobox::{seal_door_drop, open_door_drop}`.
//! - Enforces constant-time typed 6-digit full-transcript SAS matching (`verify_typed_sas`)
//!   on ALL `JoinPen` approvals and ALL `AddOwnDevice` forwards (`#5005`).
//! - Never closes a door or deletes local `DoorHybridKem` state on `device add` until
//!   `pobox_send_owner` succeeds.
//! - Resolves authoritative handle strictly from `DirectorySnapshot.members[sender_device_pubkey]`
//!   on owner-lane `DeviceAddRequest` approvals (never `knock.handle`) and always rejects `wants_host`.
//! - Persists crash-recovery directory backfill or `AddDevice` + `PUT /directory` strictly
//!   BEFORE calling `pobox_ack_owner`.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::crypto::random_bytes;
use hogman_dag::pobox::{
    DeviceAddBody, DoorKind, DoorOpenPayload, DoorSecret, KnockPayload, MailBody, MailScope,
    OwnerEnvelope, POBOX_DEFAULT_MAX_DROPS, POBOX_ID_LEN, POBOX_MAX_DROPS_LIMIT, POBOX_TTL_SECS,
    POBOX_VERSION, SignedMailPayload, compute_door_sas, open_door_drop, open_owner_mail,
    parse_door_key, seal_door_drop, seal_owner_mail, verify_door_payload_bytes,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Ed25519Signature, GrantId, GroupId, HybridKemKeyPair, HybridKemPublicKey,
    HybridSealedBox, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg,
    UnsignedLogEntry, compute_owner_ek_hash, derive_pen_transport_key,
    normalize_and_validate_device_name, normalize_member_handle, sign_acme_root_grant,
    sign_device_pop, validate_relay_url, wrap_gmk,
};
use serde::Serialize;
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore, PenClientRecord,
    PenLifecycleStatus, StoredDoorSecret, decode_hybrid_kem_keypair, delete_door_secret,
    encode_hybrid_kem_keypair, load_door_secret, save_door_secret, sweep_expired_door_keys,
};

use super::cert_grants::AUTO_SERVER_CERT_GRANT_TTL_DAYS;
use super::directory::{
    HydratedDirectory, load_or_hydrate_directory, publish_directory_with_state,
};
use super::membership::format_device_fingerprint;
use super::sync::{load_or_unwrap_verified_pen_gmk, sync_authority_state_from_registry};
use super::{
    collect_directory_relay_urls, load_or_init_master_seed, load_owner_kem_keypair,
    load_owner_secret_key_opt, load_verified_pen_gmk, parse_and_validate_relays, resolve_pen,
    store_device_hybrid_kem, unix_now_secs,
};

/// Default PO Box public door lifetime (10 minutes).
pub const DEFAULT_POBOX_DOOR_TTL_SECS: i64 = 600;

/// Default interactive wait duration for `hogman knock` approval polling (2 minutes).
pub const DEFAULT_KNOCK_WAIT_DURATION: Duration = Duration::from_secs(120);

/// Default polling interval for `hogman knock` pickup checks.
pub const DEFAULT_KNOCK_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default interval between door liveness `GET` rechecks while `hogman knock` polls pickup.
pub const DEFAULT_DOOR_LIVENESS_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Message displayed when `hogman knock` times out before approval completes (auto-service enabled).
pub const KNOCK_WAIT_TIMEOUT_MSG: &str = "waiting for approval — daemon will finish automatically";

/// Message displayed when `hogman knock` times out and automatic background service setup is disabled.
pub const KNOCK_WAIT_TIMEOUT_MANUAL_SYNC_MSG: &str =
    "waiting for approval — run 'hogman sync' once approved";

// ---------------------------------------------------------------------------
// Startup sweep & duration parsing
// ---------------------------------------------------------------------------

/// Sweeps all expired ephemeral `DoorHybridKem` keychain slots indexed in `pobox_doors.json`
/// using the current wall-clock timestamp.
pub fn sweep_expired_doors(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
) -> anyhow::Result<usize> {
    Ok(sweep_expired_door_keys(store, keychain, unix_now_secs())?)
}

/// Sweeps all expired ephemeral `DoorHybridKem` keychain slots at an explicit `now_unix`.
pub fn sweep_expired_doors_at(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    now_unix: i64,
) -> anyhow::Result<usize> {
    Ok(sweep_expired_door_keys(store, keychain, now_unix)?)
}

/// Parses a PO Box door TTL (default `600s`; supports presets `10m`, `24h`, `7d`, `<N>s/m/h/d`,
/// or bare integer seconds) and enforces `1..=POBOX_TTL_SECS`.
pub fn parse_pobox_door_ttl(raw: Option<&str>) -> anyhow::Result<i64> {
    let secs = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_POBOX_DOOR_TTL_SECS,
        Some("10m") => 600,
        Some("24h") => 86_400,
        Some("7d") => POBOX_TTL_SECS,
        Some(s) => {
            let (digits, mult) = if let Some(n) = s.strip_suffix('s') {
                (n, 1i64)
            } else if let Some(n) = s.strip_suffix('m') {
                (n, 60i64)
            } else if let Some(n) = s.strip_suffix('h') {
                (n, 3_600i64)
            } else if let Some(n) = s.strip_suffix('d') {
                (n, 86_400i64)
            } else {
                (s, 1i64)
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid door duration '{s}' (expected 10m, 24h, 7d, or <N>[s|m|h|d])");
            }
            let val: i64 = digits
                .parse()
                .with_context(|| format!("invalid door duration '{s}'"))?;
            val.checked_mul(mult)
                .ok_or_else(|| anyhow::anyhow!("door duration '{s}' overflow"))?
        }
    };
    if !(1..=POBOX_TTL_SECS).contains(&secs) {
        bail!("door duration {secs}s must be in 1..={POBOX_TTL_SECS}s (max 7 days)");
    }
    Ok(secs)
}

/// Validates `max_drops` strictly against `1..=POBOX_MAX_DROPS_LIMIT`.
pub fn validate_max_drops(max_drops: u8) -> anyhow::Result<u8> {
    if max_drops == 0 || max_drops > POBOX_MAX_DROPS_LIMIT {
        bail!("max_drops {max_drops} must be in 1..={POBOX_MAX_DROPS_LIMIT}");
    }
    Ok(max_drops)
}

// ---------------------------------------------------------------------------
// Constant-time typed SAS verification
// ---------------------------------------------------------------------------

fn parse_six_ascii_digits(raw: &str) -> Option<[u8; 6]> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() == 6 && bytes.iter().all(u8::is_ascii_digit) {
        let mut out = [0u8; 6];
        out.copy_from_slice(bytes);
        return Some(out);
    }
    if bytes.len() == 7
        && bytes[3] == b'-'
        && bytes[..3].iter().all(u8::is_ascii_digit)
        && bytes[4..].iter().all(u8::is_ascii_digit)
    {
        return Some([bytes[0], bytes[1], bytes[2], bytes[4], bytes[5], bytes[6]]);
    }
    None
}

/// Compares a user-typed 6-digit SAS code against `expected_sas` in constant time.
///
/// Accepts strictly `"123-456"` or `"123456"` (with optional leading/trailing whitespace).
/// Rejects empty strings, wrong digits, extra characters, or malformed separators.
pub fn verify_typed_sas(expected_sas: &str, typed: &str) -> bool {
    let (Some(exp), Some(got)) = (
        parse_six_ascii_digits(expected_sas),
        parse_six_ascii_digits(typed),
    ) else {
        return false;
    };
    bool::from(exp.ct_eq(&got))
}

// ---------------------------------------------------------------------------
// Open Door (JoinPen for owner, AddOwnDevice for active member)
// ---------------------------------------------------------------------------

/// Result of opening a PO Box public drop-slot door.
///
/// `door_key` and `qr_text` are wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct OpenedPoboxDoor {
    pub door_id: [u8; POBOX_ID_LEN],
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    pub door_kind: DoorKind,
    pub door_key: Zeroizing<String>,
    /// Raw QR-encodable door-key payload string (no QR rendering crate is added).
    pub qr_text: Zeroizing<String>,
    pub expires_at_unix: i64,
    pub max_drops: u8,
}

impl fmt::Debug for OpenedPoboxDoor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedPoboxDoor")
            .field("door_id", &hex::encode(self.door_id))
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("door_kind", &self.door_kind)
            .field("door_key", &"<redacted>")
            .field("qr_text", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("max_drops", &self.max_drops)
            .finish()
    }
}

/// Opens a PO Box public drop-slot door (`JoinPen` for active owner, `AddOwnDevice` for active
/// member device), persists its ephemeral `DoorHybridKem` state locally, and rolls back the local
/// secret immediately if uploading the door to `hogman-registry` fails.
pub async fn open_pobox_door(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_or_group_id: &str,
    ttl_secs: i64,
    max_drops: u8,
    allow_insecure_http: bool,
) -> anyhow::Result<OpenedPoboxDoor> {
    if !(1..=POBOX_TTL_SECS).contains(&ttl_secs) {
        bail!("door TTL {ttl_secs}s must be in 1..={POBOX_TTL_SECS}s");
    }
    let max_drops = validate_max_drops(max_drops)?;
    let rec = resolve_pen(store, pen_or_group_id)?.clone();
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    open_pobox_door_with_client(store, keychain, &client, &rec, ttl_secs, max_drops).await
}

/// Same as [`open_pobox_door`] using an explicit [`RegistryClient`] and [`PenClientRecord`].
pub async fn open_pobox_door_with_client(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    rec: &PenClientRecord,
    ttl_secs: i64,
    max_drops: u8,
) -> anyhow::Result<OpenedPoboxDoor> {
    if !(1..=POBOX_TTL_SECS).contains(&ttl_secs) {
        bail!("door TTL {ttl_secs}s must be in 1..={POBOX_TTL_SECS}s");
    }
    let max_drops = validate_max_drops(max_drops)?;

    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    let owner_sk_opt = load_owner_secret_key_opt(keychain, rec.group_id)?;
    let sync_sk = owner_sk_opt.as_ref().unwrap_or(&sk_transport);

    let (state, _) =
        sync_authority_state_from_registry(store, client, sync_sk, &rec.group_id).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before opening a door",
            rec.pen_slug
        );
    }

    if load_verified_pen_gmk(keychain, &state).is_err() {
        let _ =
            load_or_unwrap_verified_pen_gmk(store, keychain, client, &sk_transport, &state).await;
    }

    let (door_kind, opener_sk) = match owner_sk_opt {
        Some(sk_o) if sk_o.public_key() == state.pk_owner() => (DoorKind::JoinPen, sk_o),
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
            (DoorKind::AddOwnDevice, sk_transport)
        }
    };

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(client), &opener_sk).await?;

    if door_kind == DoorKind::AddOwnDevice {
        verify_directory_owner_ek(&state, &hydrated.snapshot, &rec.pen_slug)?;
    }

    // Copy ONLY owner-authenticated relay URLs (never unsigned registry hints).
    let relay_urls = if !rec.owner_signed_relay_urls.is_empty() {
        collect_directory_relay_urls(&rec.owner_signed_relay_urls)?
    } else {
        hydrated
            .snapshot
            .allowed_relay_urls
            .iter()
            .filter(|u| validate_relay_url(u).is_ok())
            .cloned()
            .collect()
    };

    let door_id: [u8; POBOX_ID_LEN] = random_bytes()?;
    let door_secret = DoorSecret::generate()?;
    let door_kp = HybridKemKeyPair::generate()?;
    let now_unix = unix_now_secs();
    let expires_at_unix = now_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| anyhow::anyhow!("door expires_at_unix overflow"))?;

    let genesis_pk_owner = (state.owner_epoch() > 1
        && state.genesis_pk_owner() != state.pk_owner())
    .then_some(state.genesis_pk_owner());

    let mut payload = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: rec.group_id,
        genesis_hash: state.genesis_hash(),
        owner_epoch: state.owner_epoch(),
        pk_owner: state.pk_owner(),
        genesis_pk_owner,
        owner_ek_hash: state.owner_ek_hash().copied(),
        pen_slug: rec.pen_slug.clone(),
        pen_apex: rec.pen_apex.clone(),
        relay_urls,
        door_kind,
        opener_pubkey: opener_sk.public_key(),
        door_ek: door_kp.public_key()?,
        opened_at_unix: now_unix,
        expires_at_unix,
        max_drops,
        sig: Ed25519Signature([0u8; 64]),
    };
    payload.sign(&opener_sk)?;

    let door_open_payload_cbor = payload.to_canonical_cbor()?;
    let door_key = payload.format_door_key(&door_secret)?;
    let qr_text = door_key.clone();

    let encoded_door_dk = encode_hybrid_kem_keypair(&door_kp)?;
    let stored = StoredDoorSecret {
        door_id,
        group_id: rec.group_id,
        door_dk: encoded_door_dk.to_vec(),
        door_secret,
        expires_at_unix,
        door_open_payload_cbor,
    };
    save_door_secret(store, keychain, &stored)?;

    if let Err(err) = client
        .pobox_open_door(&opener_sk, &rec.group_id, &payload)
        .await
    {
        let _ = delete_door_secret(store, keychain, &door_id);
        return Err(err.into());
    }

    Ok(OpenedPoboxDoor {
        door_id,
        group_id: rec.group_id,
        pen_slug: rec.pen_slug.clone(),
        pen_apex: rec.pen_apex.clone(),
        door_kind,
        door_key,
        qr_text,
        expires_at_unix,
        max_drops,
    })
}

/// Closes a PO Box public door on the registry and ALWAYS deletes its local ephemeral door secret.
///
/// Returns `Ok(true)` if the remote door existed and was closed (`204`), `Ok(false)` if it was
/// already closed or expired (`404`), and propagates non-404 remote errors after wiping the local
/// door secret.
pub async fn close_pobox_door(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_opener: &Ed25519SecretKey,
    group_id: &GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<bool> {
    let remote_res = client.pobox_close_door(sk_opener, group_id, door_id).await;
    delete_door_secret(store, keychain, door_id)?;
    Ok(remote_res?)
}

/// Convenience helper returning `POBOX_DEFAULT_MAX_DROPS` (`10`) when caller omits `max_drops`.
pub fn default_max_drops() -> u8 {
    POBOX_DEFAULT_MAX_DROPS
}

// ---------------------------------------------------------------------------
// Knock (hogman knock <hgd1....> [--server])
// ---------------------------------------------------------------------------

/// Verified result of submitting a PO Box knock drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmittedKnock {
    pub group_id: GroupId,
    pub door_id: [u8; POBOX_ID_LEN],
    pub pen_slug: String,
    pub pen_apex: String,
    pub sas: String,
    pub door_kind: DoorKind,
    pub handle: String,
    pub device_name: String,
    pub device_pubkey: Ed25519PublicKey,
    pub wants_host: bool,
    pub expires_at_unix: i64,
}

/// Outcome of interactive pickup polling after submitting a knock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnockWaitOutcome {
    Approved,
    DoorClosedOrExpired,
    TimedOut,
}

fn ensure_joinable_pen(store: &ClientStore, gid: &GroupId, pen_slug: &str) -> anyhow::Result<()> {
    if let Some(existing) = store.get_pen(gid) {
        let is_replaceable_pending =
            existing.head_seq == 0 && matches!(existing.status, PenLifecycleStatus::Active);
        if !is_replaceable_pending {
            let slug = if existing.pen_slug.is_empty() {
                pen_slug
            } else {
                existing.pen_slug.as_str()
            };
            match existing.status {
                PenLifecycleStatus::Active => bail!(
                    "already a member of pen '{slug}'; refuse to overwrite existing device key/state"
                ),
                PenLifecycleStatus::Quarantined { .. } => bail!(
                    "pen '{slug}' already exists locally in Quarantined state; refuse to overwrite existing device key/state"
                ),
                PenLifecycleStatus::Frozen { .. } => bail!(
                    "pen '{slug}' already exists locally in Frozen state; refuse to overwrite existing device key/state"
                ),
                PenLifecycleStatus::PendingDelete { .. } => bail!(
                    "pen '{slug}' is pending deletion; refuse to join or overwrite existing device key/state"
                ),
            }
        }
    }
    Ok(())
}

/// Parses a strict `hgd1.` door key, fetches and pin-verifies `DoorOpenPayload`, builds and signs
/// `KnockPayload`, computes full-transcript 6-digit SAS, persists the pending `PenClientRecord`
/// and device keys BEFORE uploading, and submits the sealed drop.
#[allow(clippy::too_many_arguments)]
pub async fn submit_pobox_knock(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    raw_key: &str,
    raw_handle: &str,
    raw_device_name: &str,
    is_server: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubmittedKnock> {
    let (door_id, payload_pin, door_secret) = parse_door_key(raw_key)?;

    let Some(door_cbor) = client.pobox_get_door_payload(&door_id).await? else {
        bail!("door not found, closed, or expired");
    };

    let door = verify_door_payload_bytes(&door_cbor, &door_id, &payload_pin)?;
    let now_unix = unix_now_secs();
    door.verify_active_at(now_unix)?;

    if is_server && door.door_kind == DoorKind::AddOwnDevice {
        bail!("cannot pass --server when knocking on an AddOwnDevice door");
    }

    ensure_joinable_pen(store, &door.group_id, &door.pen_slug)?;

    let handle = normalize_member_handle(raw_handle)?;
    let device_name = normalize_and_validate_device_name(raw_device_name)?;

    let genesis_pk_owner = if door.owner_epoch == 1 {
        if let Some(g) = door.genesis_pk_owner
            && g != door.pk_owner
        {
            bail!("door payload genesis_pk_owner does not match pk_owner at owner_epoch 1");
        }
        door.pk_owner
    } else {
        door.genesis_pk_owner.ok_or_else(|| {
            anyhow::anyhow!(
                "rotated pen (owner_epoch={}) door payload is missing genesis_pk_owner",
                door.owner_epoch
            )
        })?
    };

    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &door.group_id);
    let pk_device = sk_device.public_key();
    let dev_kem = HybridKemKeyPair::generate()?;
    let ek_device = dev_kem.public_key()?;
    let device_pop = sign_device_pop(&sk_device, &door.group_id, &ek_device)?;

    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: door.group_id,
        opener_pubkey: door.opener_pubkey,
        pk_device,
        device_key_alg: SigAlg::Ed25519,
        ek_device,
        device_pop,
        handle: handle.clone(),
        device_name: device_name.clone(),
        wants_host: is_server,
        sent_at_unix: now_unix,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&sk_device)?;
    knock.verify_for_door(&door)?;

    let sas = compute_door_sas(&door, &door_cbor, &knock)?;
    let sealed = seal_door_drop(&door, &door_secret, &knock)?;
    let sealed_cbor = sealed.to_canonical_cbor()?;

    // Persist device KEM and pending PenClientRecord BEFORE submitting drop so the daemon can
    // finish pickup automatically even if the user closes the CLI immediately.
    let relays: Vec<Url> = if door.relay_urls.is_empty() {
        Vec::new()
    } else {
        parse_and_validate_relays(&door.relay_urls, allow_insecure_http).unwrap_or_default()
    };
    let mut rec = PenClientRecord::new_joined_pin(
        door.group_id,
        door.genesis_hash,
        genesis_pk_owner,
        pk_device,
    );
    rec.pen_slug = door.pen_slug.clone();
    rec.pen_apex = door.pen_apex.clone();
    rec.pk_owner = door.pk_owner;
    rec.owner_epoch = door.owner_epoch;
    rec.min_owner_epoch = door.owner_epoch.max(1);
    rec.registry_url = client.base_url().clone();
    // Door relay hints are not owner-signed for an unapproved joiner; store strictly unsigned.
    rec.allowed_relay_urls = relays;
    rec.is_host = is_server && door.door_kind == DoorKind::JoinPen;
    rec.pending_invite_expires_at_unix = Some(door.expires_at_unix);

    store_device_hybrid_kem(keychain, door.group_id, &dev_kem)?;
    store.upsert_pen(rec)?;

    let accepted = client
        .pobox_submit_door_drop(&door_id, &sealed_cbor)
        .await?;
    if !accepted {
        bail!("door not found, closed, or expired");
    }

    Ok(SubmittedKnock {
        group_id: door.group_id,
        door_id,
        pen_slug: door.pen_slug,
        pen_apex: door.pen_apex,
        sas,
        door_kind: door.door_kind,
        handle,
        device_name,
        device_pubkey: pk_device,
        wants_host: is_server,
        expires_at_unix: door.expires_at_unix,
    })
}

/// Polls `GET /v2/pens/{group_id}/entries` (via `probe_pen_exists`) every `poll_interval` until
/// the joining device receives `200 OK` (approved), the door closes/expires (`404`), or `max_wait`
/// elapses. Rechecks door liveness at most once every [`DEFAULT_DOOR_LIVENESS_RECHECK_INTERVAL`]
/// (and once before returning [`KnockWaitOutcome::TimedOut`]).
pub async fn poll_knock_pickup(
    client: &RegistryClient,
    sk_device: &Ed25519SecretKey,
    group_id: &GroupId,
    door_id: &[u8; POBOX_ID_LEN],
    max_wait: Duration,
    poll_interval: Duration,
) -> anyhow::Result<KnockWaitOutcome> {
    poll_knock_pickup_with_door_recheck(
        client,
        sk_device,
        group_id,
        door_id,
        max_wait,
        poll_interval,
        DEFAULT_DOOR_LIVENESS_RECHECK_INTERVAL,
    )
    .await
}

/// Same as [`poll_knock_pickup`] with an explicit door liveness recheck interval.
pub async fn poll_knock_pickup_with_door_recheck(
    client: &RegistryClient,
    sk_device: &Ed25519SecretKey,
    group_id: &GroupId,
    door_id: &[u8; POBOX_ID_LEN],
    max_wait: Duration,
    poll_interval: Duration,
    door_recheck_interval: Duration,
) -> anyhow::Result<KnockWaitOutcome> {
    let start = tokio::time::Instant::now();
    let deadline = start + max_wait;
    // `submit_pobox_knock` just confirmed the door is open, so start the recheck timer now.
    let mut last_door_check = start;
    loop {
        match client.probe_pen_exists(sk_device, group_id).await {
            Ok(Some(_)) => return Ok(KnockWaitOutcome::Approved),
            Ok(None) => {}
            Err(err) if matches!(err.http_status(), Some(401 | 403 | 404)) => {}
            Err(_) => {}
        }

        let now = tokio::time::Instant::now();
        let mut checked_door = false;
        if now.duration_since(last_door_check) >= door_recheck_interval {
            last_door_check = now;
            checked_door = true;
            if let Ok(None) = client.pobox_get_door_payload(door_id).await {
                return Ok(KnockWaitOutcome::DoorClosedOrExpired);
            }
        }

        if now >= deadline {
            if !checked_door && let Ok(None) = client.pobox_get_door_payload(door_id).await {
                return Ok(KnockWaitOutcome::DoorClosedOrExpired);
            }
            return Ok(KnockWaitOutcome::TimedOut);
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(poll_interval.min(remaining)).await;
    }
}

// ---------------------------------------------------------------------------
// Fetching & decrypting door drops
// ---------------------------------------------------------------------------

/// One decrypted and cryptographically verified PO Box door drop awaiting typed SAS match.
#[derive(Debug, Clone)]
pub struct VerifiedPoboxDrop {
    pub door_id: [u8; POBOX_ID_LEN],
    pub door_kind: DoorKind,
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    pub door_open_payload_cbor: Vec<u8>,
    pub door: DoorOpenPayload,
    pub knock: KnockPayload,
    pub sas: String,
    pub fingerprint: String,
}

/// Decrypted door drops paired with the count of undecryptable/tampered drops skipped safely
/// and raw/max drop counts for auto-close decisions.
#[derive(Debug, Clone)]
pub struct DoorDropsBatch {
    pub drops: Vec<VerifiedPoboxDrop>,
    pub invalid_drop_count: usize,
    pub total_raw_drops: usize,
    pub max_drops: u8,
}

/// Loads the opener's `StoredDoorSecret`, lists raw sealed drops from the registry, decrypts each
/// with `open_door_drop` (counting invalid/tampered drops silently), and computes full-transcript
/// 6-digit SAS codes.
pub async fn fetch_and_verify_door_drops(
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_opener: &Ed25519SecretKey,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<DoorDropsBatch> {
    let secret = load_door_secret(keychain, door_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "local door secret not found for door {} (closed or expired)",
            hex::encode(door_id)
        )
    })?;
    let door = DoorOpenPayload::from_canonical_cbor(&secret.door_open_payload_cbor)?;
    door.verify()?;
    if door.door_id != *door_id || door.group_id != secret.group_id {
        bail!("stored door payload does not match stored door metadata");
    }
    let door_kp = decode_hybrid_kem_keypair(&secret.door_dk)?;

    let raw_drops = client
        .pobox_list_door_drops(sk_opener, &secret.group_id, door_id)
        .await?;

    let total_raw_drops = raw_drops.len();
    let max_drops = door.max_drops;
    let mut drops = Vec::new();
    let mut invalid_drop_count = 0usize;
    for raw in raw_drops {
        let Ok(sealed) = HybridSealedBox::from_canonical_cbor(&raw) else {
            invalid_drop_count += 1;
            continue;
        };
        let Ok(knock) = open_door_drop(&door, &secret.door_secret, &door_kp, &sealed) else {
            invalid_drop_count += 1;
            continue;
        };
        let Ok(sas) = compute_door_sas(&door, &secret.door_open_payload_cbor, &knock) else {
            invalid_drop_count += 1;
            continue;
        };
        let fingerprint = format_device_fingerprint(&knock.pk_device);
        drops.push(VerifiedPoboxDrop {
            door_id: *door_id,
            door_kind: door.door_kind,
            group_id: door.group_id,
            pen_slug: door.pen_slug.clone(),
            pen_apex: door.pen_apex.clone(),
            door_open_payload_cbor: secret.door_open_payload_cbor.clone(),
            door: door.clone(),
            knock,
            sas,
            fingerprint,
        });
    }

    Ok(DoorDropsBatch {
        drops,
        invalid_drop_count,
        total_raw_drops,
        max_drops,
    })
}

// ---------------------------------------------------------------------------
// Owner EK verification & shared Layer-0 AddDevice commit helper
// ---------------------------------------------------------------------------

fn verify_directory_owner_ek<'a>(
    state: &'a AuthorityState,
    dir: &'a DirectorySnapshot,
    pen_slug: &str,
) -> anyhow::Result<(&'a HybridKemPublicKey, &'a [u8; 32])> {
    let Some(expected_ek_hash) = state.owner_ek_hash() else {
        bail!("pen '{pen_slug}' has not committed an owner encryption key yet");
    };
    let Some(ref dir_ek) = dir.owner_ek else {
        bail!("pen '{pen_slug}' directory is missing owner_ek");
    };
    let actual = compute_owner_ek_hash(dir_ek)?;
    if !bool::from(actual.ct_eq(expected_ek_hash)) {
        bail!("directory owner_ek does not match Layer-0 owner_ek_hash commitment");
    }
    Ok((dir_ek, expected_ek_hash))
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
        if let (Some(cn), Ok(en)) = (
            cand_norm.as_deref(),
            normalize_and_validate_device_name(&profile.device_name),
        ) && cn == en
        {
            return true;
        }
    }
    false
}

/// Summary of an approved PO Box device enrollment committed to Layer-0 and directory.
#[derive(Debug, Clone, Serialize)]
pub struct PoboxApprovedDevice {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub approved_device_pubkey: Ed25519PublicKey,
    pub handle: String,
    pub device_name: String,
    pub is_host: bool,
    pub entry_seq: u64,
    pub gmk_epoch: u64,
    pub directory_seq: u64,
    pub auto_cert_grant_id: Option<GrantId>,
    pub auto_cert_grant_seq: Option<u64>,
    pub auto_cert_expires_at_unix: Option<i64>,
    pub auto_renew_enabled: bool,
}

#[allow(clippy::too_many_arguments)]
async fn commit_pobox_add_device(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    state: &mut AuthorityState,
    hydrated: HydratedDirectory,
    device_pubkey: Ed25519PublicKey,
    device_key_alg: SigAlg,
    device_ek: HybridKemPublicKey,
    device_pop: hogman_dag::DeviceKeyPop,
    handle: String,
    device_name: String,
    is_host: bool,
    no_auto_renew: bool,
) -> anyhow::Result<PoboxApprovedDevice> {
    let group_id = state.group_id();
    let current_gmk = load_verified_pen_gmk(keychain, state)?;
    let device_wrap = wrap_gmk(
        &current_gmk,
        &device_ek,
        &group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &device_pubkey,
    )?;
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey,
            device_key_alg,
            device_ek,
            device_pop,
            is_host,
            device_wrap,
        })),
    }
    .sign(sk_owner)?;

    state.apply_entry(add_entry.clone(), None)?;
    store.persist_pending_op(&add_entry)?;
    let commit = client
        .append_entry(sk_owner, &group_id, &add_entry, None, &[])
        .await?;
    store.clear_pending_op(&group_id, add_entry.body.seq)?;

    let mut auto_cert_grant_id = None;
    let mut auto_cert_grant_seq = None;
    let mut auto_cert_expires_at_unix = None;
    let mut auto_renew_record: Option<AutoRenewGrantRecord> = None;

    if is_host {
        let grant_id = GrantId::generate()?;
        let now_unix = unix_now_secs();
        let expires_at_unix = now_unix
            .checked_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400))
            .ok_or_else(|| anyhow::anyhow!("auto CertGrant expires_at_unix overflow"))?;
        let ns1_grant_sig = sign_acme_root_grant(
            sk_owner,
            &group_id,
            state.owner_epoch(),
            &grant_id,
            &device_pubkey,
            expires_at_unix,
        );
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: device_pubkey,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(sk_owner)?;

        state.apply_entry(grant_entry.clone(), None)?;
        store.persist_pending_op(&grant_entry)?;
        let grant_commit = client
            .append_entry(sk_owner, &group_id, &grant_entry, None, &[])
            .await?;
        store.clear_pending_op(&group_id, grant_entry.body.seq)?;

        auto_cert_grant_id = Some(grant_id);
        auto_cert_grant_seq = Some(grant_commit.seq);
        auto_cert_expires_at_unix = Some(expires_at_unix);
        if !no_auto_renew {
            auto_renew_record = Some(AutoRenewGrantRecord {
                grant_id,
                host_pubkey: device_pubkey,
                scope: AutoRenewScope::RootPen,
                ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                last_renewed_at_unix: now_unix,
                expires_at_unix,
            });
        }
    }

    let auto_renew_enabled = auto_renew_record.is_some();
    store.mutate_pen_atomic(&group_id, |updated_rec| {
        updated_rec.record_verified_authority_head(state);
        updated_rec.owner_epoch = state.owner_epoch();
        updated_rec.recovery_epoch = state.recovery_epoch();
        updated_rec.gmk_epoch = state.gmk_epoch();
        if let Some(ar) = auto_renew_record {
            updated_rec.record_auto_renew_grant(ar);
        }
        Ok(())
    })?;
    store.save_pen_authority_log(state)?;

    let mut dir = hydrated.snapshot;
    dir.members.insert(
        device_pubkey,
        MemberProfile {
            handle: handle.clone(),
            device_name: device_name.clone(),
        },
    );
    let pub_out = publish_directory_with_state(
        store,
        keychain,
        state,
        Some(client),
        sk_owner,
        dir,
        hydrated.dir_seq,
    )
    .await?;

    Ok(PoboxApprovedDevice {
        group_id,
        pen_slug: pub_out.pen_slug,
        approved_device_pubkey: device_pubkey,
        handle,
        device_name,
        is_host,
        entry_seq: commit.seq,
        gmk_epoch: commit.gmk_epoch,
        directory_seq: pub_out.dir_seq,
        auto_cert_grant_id,
        auto_cert_grant_seq,
        auto_cert_expires_at_unix,
        auto_renew_enabled,
    })
}

// ---------------------------------------------------------------------------
// Forward AddOwnDevice to owner lane (`hogman device add`)
// ---------------------------------------------------------------------------

/// Result of forwarding a SAS-verified `AddOwnDevice` drop to `pobox/owner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedDeviceAdd {
    pub group_id: GroupId,
    pub door_id: [u8; POBOX_ID_LEN],
    pub msg_id: [u8; POBOX_ID_LEN],
    pub device_pubkey: Ed25519PublicKey,
    pub device_name: String,
    pub inserted: bool,
    pub door_closed: bool,
}

/// Verifies an `AddOwnDevice` drop + mandatory typed SAS match, re-syncs Layer-0 + directory,
/// re-verifies `compute_owner_ek_hash(dir.owner_ek) == state.owner_ek_hash()`, seals a
/// `DeviceAddRequest` into the owner lane, and closes/deletes the door ONLY AFTER
/// `pobox_send_owner` succeeds.
pub async fn forward_device_add_to_owner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_member: &Ed25519SecretKey,
    drop: &VerifiedPoboxDrop,
    typed_sas: &str,
) -> anyhow::Result<ForwardedDeviceAdd> {
    if drop.door_kind != DoorKind::AddOwnDevice {
        bail!("expected an AddOwnDevice door drop");
    }
    if drop.knock.wants_host {
        bail!("AddOwnDevice request cannot request server/host role");
    }
    if !verify_typed_sas(&drop.sas, typed_sas) {
        bail!("SAS verify code mismatch; refusing to forward device-add request");
    }
    drop.door.verify()?;
    drop.knock.verify_for_door(&drop.door)?;
    if drop.knock.opener_pubkey != sk_member.public_key() {
        bail!("AddOwnDevice door opener_pubkey does not match this device key");
    }

    let (state, _) =
        sync_authority_state_from_registry(store, client, sk_member, &drop.group_id).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", drop.pen_slug);
    }
    if !state.active_devices().contains_key(&sk_member.public_key()) {
        bail!(
            "this device is not an active member of pen '{}'",
            drop.pen_slug
        );
    }
    if state.active_devices().contains_key(&drop.knock.pk_device) {
        bail!("device {} is already active", drop.knock.pk_device.to_hex());
    }
    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
        bail!(
            "device {} was previously revoked",
            drop.knock.pk_device.to_hex()
        );
    }

    let _gmk =
        load_or_unwrap_verified_pen_gmk(store, keychain, client, sk_member, &state).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(client), sk_member).await?;
    let (owner_ek, expected_owner_ek_hash) =
        verify_directory_owner_ek(&state, &hydrated.snapshot, &drop.pen_slug)?;

    let body = DeviceAddBody {
        knock_payload: drop.knock.clone(),
    };
    body.validate()?;

    let msg_id: [u8; POBOX_ID_LEN] = random_bytes()?;
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: drop.group_id,
        msg_id,
        sent_at_unix: unix_now_secs(),
        sender_pubkey: sk_member.public_key(),
        scope: MailScope::Owner {
            owner_epoch: state.owner_epoch(),
        },
        body: MailBody::DeviceAddRequest(Box::new(body)),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(sk_member)?;

    let env = seal_owner_mail(owner_ek, expected_owner_ek_hash, &mail)?;
    let inserted = client
        .pobox_send_owner(sk_member, &drop.group_id, &env)
        .await?;

    // Close door and delete local secret strictly AFTER `pobox_send_owner` succeeds.
    let door_closed = client
        .pobox_close_door(sk_member, &drop.group_id, &drop.door_id)
        .await
        .unwrap_or(false);
    delete_door_secret(store, keychain, &drop.door_id)?;

    Ok(ForwardedDeviceAdd {
        group_id: drop.group_id,
        door_id: drop.door_id,
        msg_id,
        device_pubkey: drop.knock.pk_device,
        device_name: drop.knock.device_name.clone(),
        inserted,
        door_closed,
    })
}

// ---------------------------------------------------------------------------
// Owner approve: JoinPen door drop
// ---------------------------------------------------------------------------

/// Crash-recovery helper for `JoinPen` approvals: if `device_pubkey` is already active in
/// Layer-0 `state` but missing from `hydrated.snapshot.members`, inserts its profile and calls
/// `publish_directory_with_state`, updating `hydrated` in place and returning `Ok(Some(dir_seq))`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn backfill_join_drop_directory_if_missing(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    state: &AuthorityState,
    hydrated: &mut HydratedDirectory,
    owner_device_pubkey: &Ed25519PublicKey,
    device_pubkey: &Ed25519PublicKey,
    normalized_handle: String,
    device_name: String,
    confirm_owner_handle: bool,
) -> anyhow::Result<Option<u64>> {
    if !state.active_devices().contains_key(device_pubkey)
        || hydrated.snapshot.members.contains_key(device_pubkey)
    {
        return Ok(None);
    }
    let norm_handle = normalize_member_handle(&normalized_handle)?;
    let norm_device_name = normalize_and_validate_device_name(&device_name)?;
    let pen_slug = &hydrated.snapshot.pen_slug;
    let active_handles = collect_active_member_handles(&hydrated.snapshot, state);
    let owner_handle = hydrated
        .snapshot
        .members
        .get(owner_device_pubkey)
        .and_then(|m| normalize_member_handle(&m.handle).ok());
    let is_owner_handle_collision = owner_handle.as_deref() == Some(norm_handle.as_str());
    if is_owner_handle_collision {
        if !confirm_owner_handle {
            bail!(
                "refusing directory backfill: handle '{norm_handle}' collides with the owner's handle in pen '{pen_slug}'"
            );
        }
        if state
            .active_devices()
            .get(device_pubkey)
            .is_some_and(|d| d.is_host)
        {
            bail!(
                "refusing directory backfill: owner-handle device must not have host/server role in pen '{pen_slug}'"
            );
        }
    } else if active_handles.contains(&norm_handle) {
        bail!(
            "refusing directory backfill: handle '{norm_handle}' is already taken in pen '{pen_slug}'"
        );
    }
    if member_has_device_name_collision(state, &hydrated.snapshot, &norm_handle, &norm_device_name)
    {
        bail!(
            "refusing directory backfill: member '{norm_handle}' already has an active device named '{norm_device_name}' in pen '{pen_slug}'"
        );
    }
    let mut dir = hydrated.snapshot.clone();
    dir.members.insert(
        *device_pubkey,
        MemberProfile {
            handle: norm_handle,
            device_name: norm_device_name,
        },
    );
    let pub_out = publish_directory_with_state(
        store,
        keychain,
        state,
        Some(client),
        sk_owner,
        dir.clone(),
        hydrated.dir_seq,
    )
    .await?;
    hydrated.snapshot = dir;
    hydrated.dir_seq = pub_out.dir_seq;
    Ok(Some(pub_out.dir_seq))
}

/// Approves a `JoinPen` door drop after enforcing mandatory typed 6-digit SAS match,
/// owner-handle collision protection (forcing `is_host=false` and requiring `confirm_owner_handle`),
/// and exact typed `"SERVER"` confirmation when `effective_wants_host == true`.
#[allow(clippy::too_many_arguments)]
pub async fn approve_pobox_join_drop(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    drop: &VerifiedPoboxDrop,
    typed_sas: &str,
    confirm_server: Option<&str>,
    handle_override: Option<&str>,
    confirm_owner_handle: bool,
    close_door_after: bool,
    no_auto_renew: bool,
) -> anyhow::Result<PoboxApprovedDevice> {
    if drop.door_kind != DoorKind::JoinPen {
        bail!("expected a JoinPen door drop");
    }
    if !verify_typed_sas(&drop.sas, typed_sas) {
        bail!("SAS verify code mismatch; refusing to approve join drop");
    }
    drop.door.verify()?;
    drop.knock.verify_for_door(&drop.door)?;

    let (mut state, _) =
        sync_authority_state_from_registry(store, client, sk_owner, &drop.group_id).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", drop.pen_slug);
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!("local owner key does not match active Layer-0 pk_owner");
    }
    if state.active_devices().contains_key(&drop.knock.pk_device) {
        bail!(
            "device {} is already active in pen '{}'",
            drop.knock.pk_device.to_hex(),
            drop.pen_slug
        );
    }
    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
        bail!(
            "device {} was previously revoked in pen '{}'",
            drop.knock.pk_device.to_hex(),
            drop.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(client), sk_owner).await?;
    let final_handle = match handle_override {
        Some(raw) => normalize_member_handle(raw)?,
        None => normalize_member_handle(&drop.knock.handle)?,
    };
    let active_handles = collect_active_member_handles(&hydrated.snapshot, &state);
    let owner_handle = store
        .get_pen(&drop.group_id)
        .and_then(|rec| hydrated.snapshot.members.get(&rec.device_pubkey))
        .and_then(|m| normalize_member_handle(&m.handle).ok());
    let is_owner_handle_collision = owner_handle.as_deref() == Some(final_handle.as_str());
    let effective_wants_host = if is_owner_handle_collision {
        if !confirm_owner_handle {
            bail!(
                "handle '{}' collides with the owner's handle in pen '{}'; refusing without explicit owner-handle confirmation",
                final_handle,
                drop.pen_slug
            );
        }
        false
    } else {
        drop.knock.wants_host
    };
    if effective_wants_host && confirm_server != Some("SERVER") {
        bail!("SERVER role request requires exact typed confirmation 'SERVER'");
    }
    if handle_override.is_some()
        && active_handles.contains(&final_handle)
        && !is_owner_handle_collision
    {
        bail!(
            "handle '{}' is already taken in pen '{}'",
            final_handle,
            drop.pen_slug
        );
    }
    if active_handles.contains(&final_handle) && !is_owner_handle_collision {
        bail!(
            "handle '{}' is already taken in pen '{}'; choose a distinct handle or have them use `hogman device add`",
            final_handle,
            drop.pen_slug
        );
    }
    if member_has_device_name_collision(
        &state,
        &hydrated.snapshot,
        &final_handle,
        &drop.knock.device_name,
    ) {
        bail!(
            "member '{}' already has an active device named '{}' in pen '{}'",
            final_handle,
            drop.knock.device_name,
            drop.pen_slug
        );
    }

    let approved = commit_pobox_add_device(
        store,
        keychain,
        client,
        sk_owner,
        &mut state,
        hydrated,
        drop.knock.pk_device,
        drop.knock.device_key_alg,
        drop.knock.ek_device.clone(),
        drop.knock.device_pop,
        final_handle,
        drop.knock.device_name.clone(),
        effective_wants_host,
        no_auto_renew,
    )
    .await?;

    if close_door_after {
        let _ = client
            .pobox_close_door(sk_owner, &drop.group_id, &drop.door_id)
            .await;
        delete_door_secret(store, keychain, &drop.door_id)?;
    }

    Ok(approved)
}

// ---------------------------------------------------------------------------
// Owner approve: DeviceAddRequest owner-lane envelopes
// ---------------------------------------------------------------------------

/// Verified owner-lane `DeviceAddRequest` resolved against Layer-0 + directory state.
#[derive(Debug, Clone)]
pub struct VerifiedOwnerDeviceAdd {
    pub msg_id: [u8; POBOX_ID_LEN],
    pub group_id: GroupId,
    pub sender_device_pubkey: Ed25519PublicKey,
    /// Strictly resolved from `DirectorySnapshot.members[sender_device_pubkey]`.
    pub authoritative_handle: String,
    pub requester_device_name: String,
    pub knock: KnockPayload,
    pub fingerprint: String,
    pub already_active: bool,
    pub missing_from_directory: bool,
    pub already_revoked: bool,
}

/// Outcome of processing one owner-lane `DeviceAddRequest`.
#[derive(Debug, Clone)]
pub enum OwnerRequestAction {
    ApprovedAndAcked(Box<PoboxApprovedDevice>),
    BackfilledDirectoryAndAcked {
        msg_id: [u8; POBOX_ID_LEN],
        device_pubkey: Ed25519PublicKey,
        handle: String,
        device_name: String,
        directory_seq: u64,
    },
    AutoAckedAlreadyPresent {
        msg_id: [u8; POBOX_ID_LEN],
        device_pubkey: Ed25519PublicKey,
    },
    AutoAckedRevoked {
        msg_id: [u8; POBOX_ID_LEN],
        device_pubkey: Ed25519PublicKey,
    },
}

/// Result batch returned by [`list_pobox_owner_requests`].
#[derive(Debug, Clone)]
pub struct OwnerRequestsBatch {
    pub requests: Vec<VerifiedOwnerDeviceAdd>,
    pub invalid_count: usize,
}

/// Lists and verifies pending owner-lane `DeviceAddRequest` envelopes from `pobox/owner`.
///
/// Resolves `authoritative_handle` strictly from `DirectorySnapshot.members[outer.sender_device_pubkey]`
/// (never from `knock.handle`) and skips/counts envelopes that fail decryption, sender activity,
/// or `wants_host == false`.
///
/// Envelopes that fail `DagError::Freshness` are intentionally left unacked so a local clock
/// skewed behind cannot delete a valid `DeviceAddRequest`; they remain queued until their
/// 7-day TTL and count against the owner-lane caps (3/sender, 20/pen).
pub async fn list_pobox_owner_requests(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    group_id: &GroupId,
) -> anyhow::Result<OwnerRequestsBatch> {
    let owner_kp = load_owner_kem_keypair(keychain, *group_id)?;
    let (state, _) = sync_authority_state_from_registry(store, client, sk_owner, group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(client), sk_owner).await?;
    let raw_items = client.pobox_list_owner(sk_owner, group_id).await?;
    let now_unix = unix_now_secs();

    let mut requests = Vec::new();
    let mut invalid_msg_ids = Vec::new();
    let mut invalid_count = 0usize;
    for raw in raw_items {
        let Ok(env) = OwnerEnvelope::from_canonical_cbor(&raw) else {
            invalid_count += 1;
            continue;
        };
        let payload =
            match open_owner_mail(&owner_kp, group_id, state.owner_epoch(), &env, now_unix) {
                Ok(p) => p,
                Err(hogman_dag::DagError::Freshness(_)) => {
                    // Leave freshness-failed envelopes unacked so a clock skewed >120 s behind
                    // cannot permanently delete a valid DeviceAddRequest.
                    invalid_count += 1;
                    continue;
                }
                Err(_) => {
                    invalid_count += 1;
                    invalid_msg_ids.push(env.msg_id);
                    continue;
                }
            };
        let MailBody::DeviceAddRequest(ref body) = payload.body else {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        };
        let knock = body.knock_payload.clone();
        drop(payload);
        if knock.wants_host {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        }
        if !state
            .active_devices()
            .contains_key(&env.sender_device_pubkey)
        {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        }
        let Some(requester_profile) = hydrated.snapshot.members.get(&env.sender_device_pubkey)
        else {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        };
        let Ok(authoritative_handle) = normalize_member_handle(&requester_profile.handle) else {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        };

        let pk_device = knock.pk_device;
        let already_active = state.active_devices().contains_key(&pk_device);
        let missing_from_directory =
            already_active && !hydrated.snapshot.members.contains_key(&pk_device);
        let already_revoked = state.revoked_pubkeys().contains(&pk_device);
        let fingerprint = format_device_fingerprint(&pk_device);

        requests.push(VerifiedOwnerDeviceAdd {
            msg_id: env.msg_id,
            group_id: *group_id,
            sender_device_pubkey: env.sender_device_pubkey,
            authoritative_handle,
            requester_device_name: requester_profile.device_name.clone(),
            knock,
            fingerprint,
            already_active,
            missing_from_directory,
            already_revoked,
        });
    }

    if !invalid_msg_ids.is_empty() {
        let _ = client
            .pobox_ack_owner(sk_owner, group_id, &invalid_msg_ids)
            .await;
    }

    Ok(OwnerRequestsBatch {
        requests,
        invalid_count,
    })
}

/// Processes a single verified owner-lane `DeviceAddRequest`:
/// - Auto-acks if `pk_device` is already revoked or already active+present in directory.
/// - Crash-recovery backfills `(authoritative_handle, device_name)` + `PUT /directory` BEFORE
///   acking if `pk_device` is active in Layer-0 but missing from directory.
/// - Otherwise commits `AddDevice(is_host: false)` + `PUT /directory` BEFORE acking.
pub async fn process_pobox_owner_request(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    req: &VerifiedOwnerDeviceAdd,
) -> anyhow::Result<OwnerRequestAction> {
    if req.knock.wants_host {
        bail!("DeviceAddRequest cannot request host/server role");
    }

    let (mut state, _) =
        sync_authority_state_from_registry(store, client, sk_owner, &req.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen {} is frozen pending RotateOwner",
            req.group_id.to_hex()
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!("local owner key does not match active Layer-0 pk_owner");
    }
    if !state
        .active_devices()
        .contains_key(&req.sender_device_pubkey)
    {
        bail!(
            "requesting device {} is no longer active in Layer-0",
            req.sender_device_pubkey.to_hex()
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(client), sk_owner).await?;
    let authoritative_handle = hydrated
        .snapshot
        .members
        .get(&req.sender_device_pubkey)
        .ok_or_else(|| anyhow::anyhow!("requesting device is missing from directory"))
        .and_then(|p| Ok(normalize_member_handle(&p.handle)?))?;

    let pk_device = req.knock.pk_device;
    if state.revoked_pubkeys().contains(&pk_device) {
        client
            .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
            .await?;
        return Ok(OwnerRequestAction::AutoAckedRevoked {
            msg_id: req.msg_id,
            device_pubkey: pk_device,
        });
    }

    if state.active_devices().contains_key(&pk_device) {
        if hydrated.snapshot.members.contains_key(&pk_device) {
            client
                .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
                .await?;
            return Ok(OwnerRequestAction::AutoAckedAlreadyPresent {
                msg_id: req.msg_id,
                device_pubkey: pk_device,
            });
        }
        // Crash-recovery backfill: PUT /directory strictly BEFORE pobox_ack_owner.
        let mut dir = hydrated.snapshot;
        dir.members.insert(
            pk_device,
            MemberProfile {
                handle: authoritative_handle.clone(),
                device_name: req.knock.device_name.clone(),
            },
        );
        let pub_out = publish_directory_with_state(
            store,
            keychain,
            &state,
            Some(client),
            sk_owner,
            dir,
            hydrated.dir_seq,
        )
        .await?;
        client
            .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
            .await?;
        return Ok(OwnerRequestAction::BackfilledDirectoryAndAcked {
            msg_id: req.msg_id,
            device_pubkey: pk_device,
            handle: authoritative_handle,
            device_name: req.knock.device_name.clone(),
            directory_seq: pub_out.dir_seq,
        });
    }

    if member_has_device_name_collision(
        &state,
        &hydrated.snapshot,
        &authoritative_handle,
        &req.knock.device_name,
    ) {
        bail!(
            "member '{}' already has an active device named '{}'",
            authoritative_handle,
            req.knock.device_name
        );
    }

    // ALWAYS `is_host: false` for owner-lane `DeviceAddRequest`.
    let approved = commit_pobox_add_device(
        store,
        keychain,
        client,
        sk_owner,
        &mut state,
        hydrated,
        pk_device,
        req.knock.device_key_alg,
        req.knock.ek_device.clone(),
        req.knock.device_pop,
        authoritative_handle,
        req.knock.device_name.clone(),
        false,
        false,
    )
    .await?;

    // Ack strictly AFTER `AddDevice` and `PUT /directory` succeed.
    client
        .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
        .await?;
    Ok(OwnerRequestAction::ApprovedAndAcked(Box::new(approved)))
}

/// Lists and approves pending owner-lane `DeviceAddRequest` envelopes for `group_id`.
///
/// When `approve_new` is `false`, only auto-ack and crash-recovery backfill items are processed
/// and unapproved new requests are left pending on the registry.
pub async fn approve_pobox_owner_requests(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    group_id: &GroupId,
    approve_new: bool,
) -> anyhow::Result<(Vec<OwnerRequestAction>, usize)> {
    let batch = list_pobox_owner_requests(store, keychain, client, sk_owner, group_id).await?;
    let mut actions = Vec::new();
    for req in &batch.requests {
        let is_recovery_or_dup = req.already_active || req.already_revoked;
        if !approve_new && !is_recovery_or_dup {
            continue;
        }
        let action = process_pobox_owner_request(store, keychain, client, sk_owner, req).await?;
        actions.push(action);
    }
    Ok((actions, batch.invalid_count))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::Path;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{delete, get, post};
    use ciborium::Value;
    use hogman_dag::cbor::{
        CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
        decode_canonical_value_int_keys, encode_canonical_value_int_keys,
    };
    use hogman_dag::{
        AuthorityState, EntryHash, GeneratedRecoveryBundle, Gmk, LogOp, SignedDirectorySnapshot,
        SignedLogEntry, WrapAlg, compute_owner_ek_hash, encrypt_directory,
        sign_genesis_freshness_attestation, sign_pen_slug_binding,
    };
    use tempfile_like::TestDir;
    use tokio::net::TcpListener;

    use super::*;
    use crate::ops::{store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk};
    use crate::state::InMemoryKeychain;

    mod tempfile_like {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);

        pub struct TestDir(PathBuf);

        impl TestDir {
            pub fn new(prefix: &str) -> Self {
                let id = SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "hogman-pobox-door-{prefix}-{}-{id}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&path);
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }

            pub fn path(&self) -> &std::path::Path {
                &self.0
            }
        }

        impl Drop for TestDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn cbor_resp(status: StatusCode, bytes: Vec<u8>) -> Response {
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/cbor"),
            )],
            bytes,
        )
            .into_response()
    }

    #[derive(Default)]
    pub(crate) struct MockState {
        pub(crate) entries: Vec<(u64, SignedLogEntry)>,
        pub(crate) directory_cbor: Option<Vec<u8>>,
        pub(crate) doors: std::collections::HashMap<String, (Vec<u8>, Vec<Vec<u8>>)>,
        pub(crate) owner_envelopes: Vec<OwnerEnvelope>,
        pub(crate) acked_owner_ids: Vec<[u8; POBOX_ID_LEN]>,
        pub(crate) fail_send_owner: bool,
        pub(crate) close_calls: Vec<String>,
        pub(crate) door_get_calls: usize,
        pub(crate) probe_calls: usize,
        pub(crate) approve_after_probes: Option<usize>,
        pub(crate) put_dir_before_ack: bool,
        pub(crate) event_log: Vec<&'static str>,
    }

    pub(crate) async fn spawn_mock_registry(
        state: Arc<Mutex<MockState>>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/v2/pens/{gid}/entries",
                get({
                    let st = Arc::clone(&state);
                    move |Path(gid): Path<String>| {
                        let st = Arc::clone(&st);
                        async move {
                            let mut guard = st.lock().unwrap();
                            guard.probe_calls += 1;
                            if let Some(threshold) = guard.approve_after_probes
                                && guard.probe_calls < threshold
                            {
                                return StatusCode::NOT_FOUND.into_response();
                            }
                            let mut head_seq = 0u64;
                            let mut head_hash = EntryHash::ZERO;
                            let mut owner_epoch = 1u64;
                            let mut recovery_epoch = 1u64;
                            let mut gmk_epoch = 1u64;
                            let mut entries_json = Vec::new();
                            for (seq, entry) in &guard.entries {
                                let hash = entry.verify_signatures_strict().unwrap();
                                head_seq = *seq;
                                head_hash = hash;
                                owner_epoch = entry.body.owner_epoch;
                                recovery_epoch = entry.body.recovery_epoch;
                                if let LogOp::Genesis(_) = entry.body.op {
                                    gmk_epoch = 1;
                                }
                                entries_json.push(serde_json::json!({
                                    "seq": seq,
                                    "owner_epoch": entry.body.owner_epoch,
                                    "entry_hash": hash.to_hex(),
                                    "is_spine": entry.body.op.is_spine_op(),
                                    "entry_cbor_hex": hex::encode(entry.to_canonical_cbor().unwrap()),
                                }));
                            }
                            let body = serde_json::json!({
                                "group_id": gid,
                                "head_seq": head_seq,
                                "head_hash": head_hash.to_hex(),
                                "owner_epoch": owner_epoch,
                                "recovery_epoch": recovery_epoch,
                                "gmk_epoch": gmk_epoch,
                                "frozen": false,
                                "pinned_relay_url": "https://relay.example",
                                "allowed_relay_urls": ["https://relay.example"],
                                "has_more": false,
                                "entries": entries_json,
                            });
                            axum::Json(body).into_response()
                        }
                    }
                })
                .post({
                    let st = Arc::clone(&state);
                    move |body: Bytes| {
                        let st = Arc::clone(&st);
                        async move {
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let cbor_hex = v["entry_cbor_hex"].as_str().unwrap();
                            let raw = hex::decode(cbor_hex).unwrap();
                            let entry = SignedLogEntry::from_canonical_cbor(&raw).unwrap();
                            let seq = entry.body.seq;
                            let owner_epoch = entry.body.owner_epoch;
                            let recovery_epoch = entry.body.recovery_epoch;
                            let group_id_hex = entry.body.group_id.to_hex();
                            let hash = entry.verify_signatures_strict().unwrap();
                            let mut guard = st.lock().unwrap();
                            guard.entries.push((seq, entry));
                            guard.event_log.push("append_entry");
                            axum::Json(serde_json::json!({
                                "group_id": group_id_hex,
                                "seq": seq,
                                "owner_epoch": owner_epoch,
                                "recovery_epoch": recovery_epoch,
                                "gmk_epoch": 1,
                                "entry_hash": hash.to_hex(),
                                "plan_tier": "free",
                                "pinned_relay_url": "https://relay.example",
                                "allowed_relay_urls": ["https://relay.example"],
                            }))
                            .into_response()
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/directory",
                get({
                    let st = Arc::clone(&state);
                    move || {
                        let st = Arc::clone(&st);
                        async move {
                            let guard = st.lock().unwrap();
                            match guard.directory_cbor.clone() {
                                Some(cbor) => cbor_resp(StatusCode::OK, cbor),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    }
                })
                .put({
                    let st = Arc::clone(&state);
                    move |body: Bytes| {
                        let st = Arc::clone(&st);
                        async move {
                            let mut guard = st.lock().unwrap();
                            guard.directory_cbor = Some(body.to_vec());
                            guard.event_log.push("put_directory");
                            let (owner_epoch, gmk_epoch, dir_seq) =
                                SignedDirectorySnapshot::from_canonical_cbor(&body)
                                    .map(|d| (d.body.owner_epoch, d.body.gmk_epoch, d.body.dir_seq))
                                    .unwrap_or((1, 1, 1));
                            axum::Json(serde_json::json!({
                                "ok": true,
                                "owner_epoch": owner_epoch,
                                "gmk_epoch": gmk_epoch,
                                "dir_seq": dir_seq,
                            }))
                            .into_response()
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/doors",
                post({
                    let st = Arc::clone(&state);
                    move |body: Bytes| {
                        let st = Arc::clone(&st);
                        async move {
                            let p = DoorOpenPayload::from_canonical_cbor(&body).unwrap();
                            let key = hex::encode(p.door_id);
                            st.lock()
                                .unwrap()
                                .doors
                                .insert(key, (body.to_vec(), Vec::new()));
                            let mut map = CborMapBuilder::new();
                            map.insert(1, cbor_bytes(p.door_id.as_slice()))
                                .insert(2, cbor_i64(p.opened_at_unix))
                                .insert(3, cbor_i64(p.expires_at_unix))
                                .insert(4, cbor_u16(u16::from(p.max_drops)));
                            let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
                            cbor_resp(StatusCode::CREATED, resp)
                        }
                    }
                }),
            )
            .route(
                "/v2/pobox/doors/{door_id}",
                get({
                    let st = Arc::clone(&state);
                    move |Path(door_id): Path<String>| {
                        let st = Arc::clone(&st);
                        async move {
                            let mut guard = st.lock().unwrap();
                            guard.door_get_calls += 1;
                            match guard.doors.get(&door_id) {
                                Some((cbor, _)) => cbor_resp(StatusCode::OK, cbor.clone()),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    }
                }),
            )
            .route(
                "/v2/pobox/doors/{door_id}/drops",
                post({
                    let st = Arc::clone(&state);
                    move |Path(door_id): Path<String>, body: Bytes| {
                        let st = Arc::clone(&st);
                        async move {
                            let mut guard = st.lock().unwrap();
                            if let Some((_, drops)) = guard.doors.get_mut(&door_id) {
                                drops.push(body.to_vec());
                                StatusCode::NO_CONTENT.into_response()
                            } else {
                                StatusCode::NOT_FOUND.into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/doors/{door_id}/drops",
                get({
                    let st = Arc::clone(&state);
                    move |Path((_gid, door_id)): Path<(String, String)>| {
                        let st = Arc::clone(&st);
                        async move {
                            let guard = st.lock().unwrap();
                            let items = guard
                                .doors
                                .get(&door_id)
                                .map(|(_, drops)| {
                                    drops.iter().cloned().map(Value::Bytes).collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(items));
                            let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
                            cbor_resp(StatusCode::OK, resp)
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/doors/{door_id}",
                delete({
                    let st = Arc::clone(&state);
                    move |Path((_gid, door_id)): Path<(String, String)>| {
                        let st = Arc::clone(&st);
                        async move {
                            let mut guard = st.lock().unwrap();
                            guard.close_calls.push(door_id.clone());
                            if guard.doors.remove(&door_id).is_some() {
                                StatusCode::NO_CONTENT.into_response()
                            } else {
                                StatusCode::NOT_FOUND.into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/owner",
                post({
                    let st = Arc::clone(&state);
                    move |body: Bytes| {
                        let st = Arc::clone(&st);
                        async move {
                            let mut guard = st.lock().unwrap();
                            if guard.fail_send_owner {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
                            }
                            let env = OwnerEnvelope::from_canonical_cbor(&body).unwrap();
                            guard.owner_envelopes.push(env);
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Bool(true));
                            cbor_resp(
                                StatusCode::CREATED,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    }
                })
                .get({
                    let st = Arc::clone(&state);
                    move || {
                        let st = Arc::clone(&st);
                        async move {
                            let guard = st.lock().unwrap();
                            let items: Vec<Value> = guard
                                .owner_envelopes
                                .iter()
                                .map(|e| Value::Bytes(e.to_canonical_cbor().unwrap()))
                                .collect();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(items));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/owner/ack",
                post({
                    let st = Arc::clone(&state);
                    move |body: Bytes| {
                        let st = Arc::clone(&st);
                        async move {
                            let val = decode_canonical_value_int_keys(&body).unwrap();
                            let mut r = CborMapReader::new(&val).unwrap();
                            let ids = r.take_required(1).unwrap().as_array().unwrap().clone();
                            let mut guard = st.lock().unwrap();
                            if guard.event_log.contains(&"put_directory") {
                                guard.put_dir_before_ack = true;
                            }
                            guard.event_log.push("ack_owner");
                            let mut count = 0u64;
                            for id_val in ids {
                                let raw = id_val.as_bytes().unwrap();
                                let id: [u8; POBOX_ID_LEN] = raw.as_slice().try_into().unwrap();
                                guard.acked_owner_ids.push(id);
                                let before = guard.owner_envelopes.len();
                                guard.owner_envelopes.retain(|e| e.msg_id != id);
                                if guard.owner_envelopes.len() != before {
                                    count += 1;
                                }
                            }
                            let mut map = CborMapBuilder::new();
                            map.insert(1, cbor_u64(count));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), handle)
    }

    struct PenFixture {
        _owner_dir: TestDir,
        owner_store: ClientStore,
        owner_kc: InMemoryKeychain,
        sk_owner: Ed25519SecretKey,
        owner_kp: HybridKemKeyPair,
        sk_member: Ed25519SecretKey,
        group_id: GroupId,
        gmk: Gmk,
        registry_url: Url,
        mock: Arc<Mutex<MockState>>,
        _server: tokio::task::JoinHandle<()>,
    }

    async fn setup_pen_fixture() -> PenFixture {
        let owner_dir = TestDir::new("owner");
        let mut owner_store = ClientStore::open(owner_dir.path().to_path_buf()).unwrap();
        let owner_kc = InMemoryKeychain::new();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_kp = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let gmk = Gmk::generate().unwrap();

        let owner_master_seed = load_or_init_master_seed(&owner_kc).unwrap();
        let sk_owner_dev = derive_pen_transport_key(&owner_master_seed, &group_id);
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();
        let owner_dev_pop = sign_device_pop(&sk_owner_dev, &group_id, &owner_dev_ek).unwrap();
        let owner_wrap = wrap_gmk(
            &gmk,
            &owner_dev_ek,
            &group_id,
            1,
            1,
            &sk_owner_dev.public_key(),
        )
        .unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();

        let mut dir_snap = DirectorySnapshot {
            pen_name: "farm".to_owned(),
            pen_slug: "farm".to_owned(),
            owner_ek: Some(owner_ek),
            allowed_relay_urls: vec!["https://relay.example".to_owned()],
            pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, group_id, 1, "farm").unwrap()),
            ..Default::default()
        };
        dir_snap.members.insert(
            sk_owner_dev.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap).unwrap();

        let genesis_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(owner_wrap.wrap_alg),
            op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: sk_owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek,
                initial_device_pop: owner_dev_pop,
                initial_device_is_host: false,
                initial_device_wrap: owner_wrap,
                recovery_wrap: rec_wrap,
                key_commit: hogman_dag::compute_key_commit(&group_id, 1, 1, &gmk),
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let mut state = AuthorityState::from_genesis(genesis_entry.clone()).unwrap();

        // Add an active member device (`alice` / `alice-laptop`).
        let sk_member = Ed25519SecretKey::generate().unwrap();
        let member_kem = HybridKemKeyPair::generate().unwrap();
        let member_ek = member_kem.public_key().unwrap();
        let member_pop = sign_device_pop(&sk_member, &group_id, &member_ek).unwrap();
        let member_wrap =
            wrap_gmk(&gmk, &member_ek, &group_id, 1, 1, &sk_member.public_key()).unwrap();
        let add_member = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(member_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_member.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: member_ek,
                device_pop: member_pop,
                is_host: false,
                device_wrap: member_wrap,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_member.clone(), None).unwrap();
        dir_snap.members.insert(
            sk_member.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-laptop".to_owned(),
            },
        );

        let signed_dir =
            SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir_snap).unwrap();
        let mock = Arc::new(Mutex::new(MockState {
            entries: vec![(1, genesis_entry), (2, add_member)],
            directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
            ..Default::default()
        }));
        let (registry_url, server) = spawn_mock_registry(Arc::clone(&mock)).await;

        let mut rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "farm".to_owned(),
            "p.hogpen.network".to_owned(),
            sk_owner_dev.public_key(),
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            registry_url.clone(),
            vec![Url::parse("https://relay.example").unwrap()],
            Some(dir_snap),
        );
        rec.owner_signed_relay_urls = vec![Url::parse("https://relay.example").unwrap()];
        rec.directory_seq = 1;
        rec.record_verified_authority_head(&state);
        owner_store.upsert_pen(rec).unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();
        store_owner_secret_key(&owner_kc, group_id, &sk_owner).unwrap();
        store_owner_kem_keypair(&owner_kc, group_id, &owner_kp).unwrap();
        store_pen_gmk(&owner_kc, group_id, &gmk).unwrap();
        store_device_hybrid_kem(&owner_kc, group_id, &owner_dev_kem).unwrap();

        PenFixture {
            _owner_dir: owner_dir,
            owner_store,
            owner_kc,
            sk_owner,
            owner_kp,
            sk_member,
            group_id,
            gmk,
            registry_url,
            mock,
            _server: server,
        }
    }

    #[test]
    fn verify_typed_sas_accepts_canonical_and_rejects_malformed() {
        assert!(verify_typed_sas("123-456", "123-456"));
        assert!(verify_typed_sas("123-456", "123456"));
        assert!(verify_typed_sas("123-456", "  123-456\n"));
        assert!(!verify_typed_sas("123-456", "123-457"));
        assert!(!verify_typed_sas("123-456", ""));
        assert!(!verify_typed_sas("123-456", "12345"));
        assert!(!verify_typed_sas("123-456", "1234567"));
        assert!(!verify_typed_sas("123-456", "123 456"));
        assert!(!verify_typed_sas("123-456", "12-3456"));
        assert!(!verify_typed_sas("123-456", "123-456x"));
        assert!(!verify_typed_sas("invalid", "123456"));
    }

    #[test]
    fn open_parse_seal_open_round_trip_binds_door_secret() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let group_id = GroupId::generate().unwrap();
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let dev_kp = HybridKemKeyPair::generate().unwrap();
        let door_secret = DoorSecret::generate().unwrap();
        let wrong_secret = DoorSecret::from_bytes([0xfe; POBOX_ID_LEN]);
        let now = unix_now_secs();

        let mut door = DoorOpenPayload {
            version: POBOX_VERSION,
            door_id: random_bytes().unwrap(),
            group_id,
            genesis_hash: EntryHash([0x42; 32]),
            owner_epoch: 1,
            pk_owner: sk_owner.public_key(),
            genesis_pk_owner: None,
            owner_ek_hash: None,
            pen_slug: "myfarm".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            relay_urls: vec!["https://relay.example".to_owned()],
            door_kind: DoorKind::JoinPen,
            opener_pubkey: sk_owner.public_key(),
            door_ek: door_kp.public_key().unwrap(),
            opened_at_unix: now,
            expires_at_unix: now + 600,
            max_drops: 10,
            sig: Ed25519Signature([0u8; 64]),
        };
        door.sign(&sk_owner).unwrap();
        let door_cbor = door.to_canonical_cbor().unwrap();
        let key_str = door.format_door_key(&door_secret).unwrap();

        let (parsed_id, parsed_pin, parsed_secret) = parse_door_key(&key_str).unwrap();
        assert_eq!(parsed_id, door.door_id);
        assert_eq!(parsed_secret, door_secret);
        let verified_door = verify_door_payload_bytes(&door_cbor, &parsed_id, &parsed_pin).unwrap();

        let dev_ek = dev_kp.public_key().unwrap();
        let mut knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: parsed_id,
            group_id,
            opener_pubkey: verified_door.opener_pubkey,
            pk_device: sk_dev.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev_ek.clone(),
            device_pop: sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap(),
            handle: "bob".to_owned(),
            device_name: "bob-phone".to_owned(),
            wants_host: false,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        knock.sign(&sk_dev).unwrap();

        let sealed = seal_door_drop(&verified_door, &parsed_secret, &knock).unwrap();
        let opened = open_door_drop(&verified_door, &door_secret, &door_kp, &sealed).unwrap();
        assert_eq!(opened.pk_device, sk_dev.public_key());
        assert_eq!(opened.handle, "bob");
        assert!(open_door_drop(&verified_door, &wrong_secret, &door_kp, &sealed).is_err());
    }

    #[tokio::test]
    async fn approve_pobox_join_drop_enforces_sas_and_server_confirmation() {
        let mut fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let opened = open_pobox_door(&mut fx.owner_store, &fx.owner_kc, "farm", 600, 10, true)
            .await
            .unwrap();

        let joiner_dir = TestDir::new("joiner-server");
        let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
        let joiner_kc = InMemoryKeychain::new();
        let knocked = submit_pobox_knock(
            &mut joiner_store,
            &joiner_kc,
            &client,
            &opened.door_key,
            "bob",
            "bob-srv",
            true,
            true,
        )
        .await
        .unwrap();
        assert!(knocked.wants_host);

        let batch =
            fetch_and_verify_door_drops(&fx.owner_kc, &client, &fx.sk_owner, &opened.door_id)
                .await
                .unwrap();
        assert_eq!(batch.drops.len(), 1);
        let drop = &batch.drops[0];

        // Wrong SAS rejected
        assert!(
            approve_pobox_join_drop(
                &mut fx.owner_store,
                &fx.owner_kc,
                &client,
                &fx.sk_owner,
                drop,
                "000-000",
                Some("SERVER"),
                None,
                false,
                false,
                false,
            )
            .await
            .is_err()
        );

        // Missing/lowercase SERVER confirmation rejected
        assert!(
            approve_pobox_join_drop(
                &mut fx.owner_store,
                &fx.owner_kc,
                &client,
                &fx.sk_owner,
                drop,
                &drop.sas,
                Some("server"),
                None,
                false,
                false,
                false,
            )
            .await
            .is_err()
        );

        // Exact SAS + exact SERVER succeeds and issues auto 90-day CertGrant
        let approved = approve_pobox_join_drop(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            drop,
            &drop.sas.replace('-', ""),
            Some("SERVER"),
            None,
            false,
            true,
            false,
        )
        .await
        .unwrap();
        assert!(approved.is_host);
        assert!(approved.auto_cert_grant_id.is_some());
        assert!(approved.auto_renew_enabled);
    }

    #[tokio::test]
    async fn forward_device_add_rejects_wants_host_and_keeps_door_open_on_send_failure() {
        let mut fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        let door_kp = HybridKemKeyPair::generate().unwrap();
        let door_id: [u8; POBOX_ID_LEN] = random_bytes().unwrap();
        let door_secret = DoorSecret::generate().unwrap();
        let now = unix_now_secs();
        let owner_ek = fx.owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

        let mut door = DoorOpenPayload {
            version: POBOX_VERSION,
            door_id,
            group_id: fx.group_id,
            genesis_hash: fx.owner_store.get_pen(&fx.group_id).unwrap().genesis_hash,
            owner_epoch: 1,
            pk_owner: fx.sk_owner.public_key(),
            genesis_pk_owner: None,
            owner_ek_hash: Some(owner_ek_hash),
            pen_slug: "farm".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            relay_urls: vec!["https://relay.example".to_owned()],
            door_kind: DoorKind::AddOwnDevice,
            opener_pubkey: fx.sk_member.public_key(),
            door_ek: door_kp.public_key().unwrap(),
            opened_at_unix: now,
            expires_at_unix: now + 600,
            max_drops: 10,
            sig: Ed25519Signature([0u8; 64]),
        };
        door.sign(&fx.sk_member).unwrap();
        let door_cbor = door.to_canonical_cbor().unwrap();

        let member_dir = TestDir::new("member");
        let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
        let member_kc = InMemoryKeychain::new();
        let mut member_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
        member_rec.device_pubkey = fx.sk_member.public_key();
        member_store.upsert_pen(member_rec).unwrap();
        member_store
            .save_pen_authority_log(
                &fx.owner_store
                    .load_pen_authority_log(&fx.group_id)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        store_pen_gmk(&member_kc, fx.group_id, &fx.gmk).unwrap();
        save_door_secret(
            &member_store,
            &member_kc,
            &StoredDoorSecret {
                door_id,
                group_id: fx.group_id,
                door_dk: encode_hybrid_kem_keypair(&door_kp).unwrap().to_vec(),
                door_secret,
                expires_at_unix: now + 600,
                door_open_payload_cbor: door_cbor.clone(),
            },
        )
        .unwrap();

        let new_dev_sk = Ed25519SecretKey::generate().unwrap();
        let new_dev_kp = HybridKemKeyPair::generate().unwrap();
        let new_dev_ek = new_dev_kp.public_key().unwrap();
        let mut knock = KnockPayload {
            version: POBOX_VERSION,
            door_id,
            group_id: fx.group_id,
            opener_pubkey: fx.sk_member.public_key(),
            pk_device: new_dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: new_dev_ek.clone(),
            device_pop: sign_device_pop(&new_dev_sk, &fx.group_id, &new_dev_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "alice-tablet".to_owned(),
            wants_host: true,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        knock.sign(&new_dev_sk).unwrap();
        let sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();

        let bad_drop = VerifiedPoboxDrop {
            door_id,
            door_kind: DoorKind::AddOwnDevice,
            group_id: fx.group_id,
            pen_slug: "farm".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            door_open_payload_cbor: door_cbor.clone(),
            door: door.clone(),
            knock: knock.clone(),
            sas: sas.clone(),
            fingerprint: format_device_fingerprint(&knock.pk_device),
        };
        assert!(
            forward_device_add_to_owner(
                &mut member_store,
                &member_kc,
                &client,
                &fx.sk_member,
                &bad_drop,
                &sas,
            )
            .await
            .is_err()
        );

        // Valid AddOwnDevice knock, but pobox_send_owner fails -> door MUST NOT close.
        knock.wants_host = false;
        knock.sign(&new_dev_sk).unwrap();
        let good_sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();
        let good_drop = VerifiedPoboxDrop {
            knock,
            sas: good_sas.clone(),
            ..bad_drop
        };
        fx.mock.lock().unwrap().fail_send_owner = true;
        assert!(
            forward_device_add_to_owner(
                &mut member_store,
                &member_kc,
                &client,
                &fx.sk_member,
                &good_drop,
                &good_sas,
            )
            .await
            .is_err()
        );
        assert!(fx.mock.lock().unwrap().close_calls.is_empty());
        assert!(load_door_secret(&member_kc, &door_id).unwrap().is_some());
    }

    #[tokio::test]
    async fn approve_pobox_owner_requests_uses_directory_handle_and_backfills_before_ack() {
        let mut fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let owner_ek = fx.owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let now = unix_now_secs();

        // Case 1: New device with spoofed knock.handle = "eviladmin" -> must become "alice"!
        let dev1_sk = Ed25519SecretKey::generate().unwrap();
        let dev1_kp = HybridKemKeyPair::generate().unwrap();
        let dev1_ek = dev1_kp.public_key().unwrap();
        let mut knock1 = KnockPayload {
            version: POBOX_VERSION,
            door_id: [0x11; POBOX_ID_LEN],
            group_id: fx.group_id,
            opener_pubkey: fx.sk_member.public_key(),
            pk_device: dev1_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev1_ek.clone(),
            device_pop: sign_device_pop(&dev1_sk, &fx.group_id, &dev1_ek).unwrap(),
            handle: "eviladmin".to_owned(),
            device_name: "alice-phone".to_owned(),
            wants_host: false,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        knock1.sign(&dev1_sk).unwrap();
        let mut mail1 = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: fx.group_id,
            msg_id: [0xa1; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: fx.sk_member.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: knock1,
            })),
            sig: Ed25519Signature([0u8; 64]),
        };
        mail1.sign(&fx.sk_member).unwrap();
        let env1 = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail1).unwrap();
        fx.mock.lock().unwrap().owner_envelopes.push(env1);

        let (actions, invalid) = approve_pobox_owner_requests(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &fx.group_id,
            true,
        )
        .await
        .unwrap();
        assert_eq!(invalid, 0);
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            OwnerRequestAction::ApprovedAndAcked(approved) => {
                assert_eq!(approved.handle, "alice");
                assert!(!approved.is_host);
                assert_eq!(approved.device_name, "alice-phone");
            }
            other => panic!("expected ApprovedAndAcked, got {other:?}"),
        }

        // Case 2: Crash-recovery backfill — already in Layer-0, missing from directory.
        let dev2_sk = Ed25519SecretKey::generate().unwrap();
        let dev2_kp = HybridKemKeyPair::generate().unwrap();
        let dev2_ek = dev2_kp.public_key().unwrap();
        let dev2_pop = sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap();
        let dev2_wrap =
            wrap_gmk(&fx.gmk, &dev2_ek, &fx.group_id, 1, 1, &dev2_sk.public_key()).unwrap();
        let mut st_now = fx
            .owner_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        let add2 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: st_now.head_seq() + 1,
            prev_hash: st_now.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(dev2_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev2_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: dev2_ek.clone(),
                device_pop: dev2_pop,
                is_host: false,
                device_wrap: dev2_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        st_now.apply_entry(add2.clone(), None).unwrap();
        fx.mock.lock().unwrap().entries.push((add2.body.seq, add2));
        fx.mock.lock().unwrap().event_log.clear();
        fx.mock.lock().unwrap().put_dir_before_ack = false;

        let mut knock2 = KnockPayload {
            version: POBOX_VERSION,
            door_id: [0x22; POBOX_ID_LEN],
            group_id: fx.group_id,
            opener_pubkey: fx.sk_member.public_key(),
            pk_device: dev2_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev2_ek,
            device_pop: dev2_pop,
            handle: "spoofed".to_owned(),
            device_name: "alice-mini".to_owned(),
            wants_host: false,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        knock2.sign(&dev2_sk).unwrap();
        let mut mail2 = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: fx.group_id,
            msg_id: [0xb2; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: fx.sk_member.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: knock2,
            })),
            sig: Ed25519Signature([0u8; 64]),
        };
        mail2.sign(&fx.sk_member).unwrap();
        let env2 = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail2).unwrap();
        fx.mock.lock().unwrap().owner_envelopes.push(env2);

        let (actions2, _) = approve_pobox_owner_requests(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &fx.group_id,
            false,
        )
        .await
        .unwrap();
        assert_eq!(actions2.len(), 1);
        assert!(matches!(
            &actions2[0],
            OwnerRequestAction::BackfilledDirectoryAndAcked { handle, device_name, .. }
                if handle == "alice" && device_name == "alice-mini"
        ));
        assert!(fx.mock.lock().unwrap().put_dir_before_ack);
    }

    #[tokio::test]
    async fn poll_knock_pickup_throttles_door_get_and_returns_approved() {
        let fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let door_id = [0x55; POBOX_ID_LEN];
        {
            let mut st = fx.mock.lock().unwrap();
            st.doors
                .insert(hex::encode(door_id), (vec![0u8; 4], Vec::new()));
            st.probe_calls = 0;
            st.door_get_calls = 0;
            st.approve_after_probes = Some(20);
        }

        let outcome = poll_knock_pickup_with_door_recheck(
            &client,
            &sk_dev,
            &fx.group_id,
            &door_id,
            Duration::from_millis(800),
            Duration::from_millis(10),
            Duration::from_millis(150),
        )
        .await
        .unwrap();
        assert_eq!(outcome, KnockWaitOutcome::Approved);

        let st = fx.mock.lock().unwrap();
        assert_eq!(st.probe_calls, 20);
        assert!(
            st.door_get_calls <= 2,
            "expected <= 2 door GET requests during 20-tick wait, got {}",
            st.door_get_calls
        );
    }

    #[tokio::test]
    async fn list_pobox_owner_requests_acks_invalid_envelope() {
        let mut fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let owner_ek = fx.owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let now = unix_now_secs();

        // Construct an owner-lane DeviceAddRequest from an unknown/non-member sender.
        let rogue_sk = Ed25519SecretKey::generate().unwrap();
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let dev_kp = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kp.public_key().unwrap();
        let mut bad_knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: [0x33; POBOX_ID_LEN],
            group_id: fx.group_id,
            opener_pubkey: rogue_sk.public_key(),
            pk_device: dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev_ek.clone(),
            device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "alice-bad-srv".to_owned(),
            wants_host: false,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        bad_knock.sign(&dev_sk).unwrap();
        let bad_msg_id = [0xc9; POBOX_ID_LEN];
        let mut bad_mail = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: fx.group_id,
            msg_id: bad_msg_id,
            sent_at_unix: now,
            sender_pubkey: rogue_sk.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: bad_knock,
            })),
            sig: Ed25519Signature([0u8; 64]),
        };
        bad_mail.sign(&rogue_sk).unwrap();
        let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &bad_mail).unwrap();
        fx.mock.lock().unwrap().owner_envelopes.push(env);

        let batch = list_pobox_owner_requests(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &fx.group_id,
        )
        .await
        .unwrap();
        assert_eq!(batch.invalid_count, 1);
        assert!(batch.requests.is_empty());

        let st = fx.mock.lock().unwrap();
        assert!(st.acked_owner_ids.contains(&bad_msg_id));
        assert!(st.owner_envelopes.is_empty());
    }

    #[tokio::test]
    async fn list_pobox_owner_requests_skips_ack_on_freshness_error_but_acks_rogue() {
        let mut fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let owner_ek = fx.owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let now = unix_now_secs();

        // Envelope 1: valid member sender, but sent_at_unix = now + 300 (fails freshness).
        let dev1_sk = Ed25519SecretKey::generate().unwrap();
        let dev1_kp = HybridKemKeyPair::generate().unwrap();
        let dev1_ek = dev1_kp.public_key().unwrap();
        let mut future_knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: [0x44; POBOX_ID_LEN],
            group_id: fx.group_id,
            opener_pubkey: fx.sk_member.public_key(),
            pk_device: dev1_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev1_ek.clone(),
            device_pop: sign_device_pop(&dev1_sk, &fx.group_id, &dev1_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "alice-future".to_owned(),
            wants_host: false,
            sent_at_unix: now + 300,
            sig: Ed25519Signature([0u8; 64]),
        };
        future_knock.sign(&dev1_sk).unwrap();
        let future_msg_id = [0xd1; POBOX_ID_LEN];
        let mut future_mail = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: fx.group_id,
            msg_id: future_msg_id,
            sent_at_unix: now + 300,
            sender_pubkey: fx.sk_member.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: future_knock,
            })),
            sig: Ed25519Signature([0u8; 64]),
        };
        future_mail.sign(&fx.sk_member).unwrap();
        let future_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &future_mail).unwrap();

        // Envelope 2: unauthorized/rogue sender (must still be acked).
        let rogue_sk = Ed25519SecretKey::generate().unwrap();
        let dev2_sk = Ed25519SecretKey::generate().unwrap();
        let dev2_kp = HybridKemKeyPair::generate().unwrap();
        let dev2_ek = dev2_kp.public_key().unwrap();
        let mut rogue_knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: [0x45; POBOX_ID_LEN],
            group_id: fx.group_id,
            opener_pubkey: rogue_sk.public_key(),
            pk_device: dev2_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev2_ek.clone(),
            device_pop: sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "alice-rogue".to_owned(),
            wants_host: false,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        rogue_knock.sign(&dev2_sk).unwrap();
        let rogue_msg_id = [0xd2; POBOX_ID_LEN];
        let mut rogue_mail = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: fx.group_id,
            msg_id: rogue_msg_id,
            sent_at_unix: now,
            sender_pubkey: rogue_sk.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: rogue_knock,
            })),
            sig: Ed25519Signature([0u8; 64]),
        };
        rogue_mail.sign(&rogue_sk).unwrap();
        let rogue_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &rogue_mail).unwrap();

        {
            let mut st = fx.mock.lock().unwrap();
            st.owner_envelopes.push(future_env);
            st.owner_envelopes.push(rogue_env);
        }

        let batch = list_pobox_owner_requests(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &fx.group_id,
        )
        .await
        .unwrap();
        assert_eq!(batch.invalid_count, 2);
        assert!(batch.requests.is_empty());

        let st = fx.mock.lock().unwrap();
        assert!(!st.acked_owner_ids.contains(&future_msg_id));
        assert!(st.acked_owner_ids.contains(&rogue_msg_id));
        assert_eq!(st.owner_envelopes.len(), 1);
        assert_eq!(st.owner_envelopes[0].msg_id, future_msg_id);
    }

    #[tokio::test]
    async fn backfill_join_drop_directory_refuses_collisions_and_allows_distinct_handle() {
        let mut fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let owner_device_pubkey = fx.owner_store.get_pen(&fx.group_id).unwrap().device_pubkey;

        // Add a new device to Layer-0 without adding it to the directory snapshot.
        let missing_sk = Ed25519SecretKey::generate().unwrap();
        let missing_kp = HybridKemKeyPair::generate().unwrap();
        let missing_ek = missing_kp.public_key().unwrap();
        let missing_pop = sign_device_pop(&missing_sk, &fx.group_id, &missing_ek).unwrap();
        let missing_wrap = wrap_gmk(
            &fx.gmk,
            &missing_ek,
            &fx.group_id,
            1,
            1,
            &missing_sk.public_key(),
        )
        .unwrap();
        let mut state = fx
            .owner_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        let add_missing = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(missing_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: missing_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: missing_ek,
                device_pop: missing_pop,
                is_host: false,
                device_wrap: missing_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        state.apply_entry(add_missing.clone(), None).unwrap();
        fx.owner_store.save_pen_authority_log(&state).unwrap();
        fx.mock
            .lock()
            .unwrap()
            .entries
            .push((add_missing.body.seq, add_missing));

        let mut hydrated = load_or_hydrate_directory(
            &fx.owner_store,
            &fx.owner_kc,
            &state,
            Some(&client),
            &fx.sk_owner,
        )
        .await
        .unwrap();

        // Owner handle collision refused.
        let owner_err = backfill_join_drop_directory_if_missing(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &state,
            &mut hydrated,
            &owner_device_pubkey,
            &missing_sk.public_key(),
            "owner".to_owned(),
            "spoof-owner".to_owned(),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            owner_err.to_string().contains("collides with the owner"),
            "unexpected error: {owner_err}"
        );

        // Active member handle collision refused.
        let member_err = backfill_join_drop_directory_if_missing(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &state,
            &mut hydrated,
            &owner_device_pubkey,
            &missing_sk.public_key(),
            "alice".to_owned(),
            "spoof-alice".to_owned(),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            member_err.to_string().contains("already taken"),
            "unexpected error: {member_err}"
        );
        assert!(
            !hydrated
                .snapshot
                .members
                .contains_key(&missing_sk.public_key())
        );

        // Distinct non-colliding handle succeeds.
        let dir_seq = backfill_join_drop_directory_if_missing(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            &state,
            &mut hydrated,
            &owner_device_pubkey,
            &missing_sk.public_key(),
            "charlie".to_owned(),
            "charlie-phone".to_owned(),
            false,
        )
        .await
        .unwrap();
        assert!(dir_seq.is_some());
        let inserted = hydrated
            .snapshot
            .members
            .get(&missing_sk.public_key())
            .unwrap();
        assert_eq!(inserted.handle, "charlie");
        assert_eq!(inserted.device_name, "charlie-phone");
    }
}
