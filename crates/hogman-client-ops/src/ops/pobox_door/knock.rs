//! PO Box knock submission, pickup polling, and door-drop decryption.

use std::fmt;
use std::time::Duration;

use anyhow::bail;
use hogman_dag::pobox::{
    DoorKind, DoorOpenPayload, DoorSecret, KnockPayload, POBOX_ID_LEN, POBOX_VERSION,
    compute_door_drop_id, compute_door_sas, open_door_drop, parse_door_key, seal_door_drop,
    verify_door_payload_bytes,
};
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GroupId, HybridKemKeyPair,
    HybridSealedBox, RESERVED_OWN_DEVICE_HANDLE, SigAlg, derive_pen_transport_key,
    normalize_and_validate_device_name, normalize_member_handle, normalize_member_handle_for_write,
    sign_device_pop,
};
use url::Url;

use crate::ops::membership::format_device_fingerprint;
use crate::ops::{
    load_or_init_master_seed, parse_and_validate_relays, store_device_hybrid_kem, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, HotKeychainStore, PenClientRecord, PenLifecycleStatus, decode_hybrid_kem_keypair,
    load_door_secret,
};

use super::DEFAULT_DOOR_LIVENESS_RECHECK_INTERVAL;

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

/// Plain-English error returned when `--server` is passed against an `AddOwnDevice` door (`#6111`).
pub const OWN_DEVICE_SERVER_FLAG_ERR: &str = "Own-device doors add a regular device first (omit --server). After approval, run 'hogman server enable <handle> <device>' to enable hosting.";

/// Plain-English error returned when `--handle` is explicitly passed against an `AddOwnDevice` door (`#6111`).
pub const OWN_DEVICE_HANDLE_FLAG_ERR: &str =
    "Own-device doors inherit your handle automatically (omit --handle).";

/// Plain-English error returned when a door key points to a closed, expired, or already-used door (`D-132`).
pub const DOOR_CLOSED_OR_USED_ERR: &str = "door is closed, expired, or its key was already used; ask the pen owner for a new key (and tell them immediately if you expected to be the only person using a single-use key)";

/// Pin-verified PO Box door fetched before prompting for member handle / device name (`#6111`).
///
/// Redacts `door_secret` in [`fmt::Debug`].
#[derive(Clone)]
pub struct VerifiedKnockDoor {
    pub door_id: [u8; POBOX_ID_LEN],
    pub door_cbor: Vec<u8>,
    pub door: DoorOpenPayload,
    pub door_secret: DoorSecret,
}

impl fmt::Debug for VerifiedKnockDoor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedKnockDoor")
            .field("door_id", &hex::encode(self.door_id))
            .field("door_kind", &self.door.door_kind)
            .field("pen_slug", &self.door.pen_slug)
            .field("door_secret", &"<redacted>")
            .finish()
    }
}

/// Parses a strict `hgd1.` door key, fetches `DoorOpenPayload` from `client`, verifies its
/// payload pin, freshness, and dev-guard rules, and returns the verified door so callers can
/// inspect `door.door_kind` BEFORE prompting for a handle (`#6111`).
pub async fn fetch_and_verify_door_for_knock(
    client: &RegistryClient,
    raw_key: &str,
) -> anyhow::Result<VerifiedKnockDoor> {
    let (door_id, payload_pin, door_secret) = parse_door_key(raw_key)?;

    let Some(door_cbor) = client.pobox_get_door_payload(&door_id).await? else {
        bail!("{DOOR_CLOSED_OR_USED_ERR}");
    };

    let door = verify_door_payload_bytes(&door_cbor, &door_id, &payload_pin)?;
    let now_unix = unix_now_secs();
    door.verify_active_at(now_unix)?;
    crate::dev_guard::reject_prod_domain_in_dev_client("door.pen_apex", &door.pen_apex)?;
    for relay in &door.relay_urls {
        crate::dev_guard::reject_prod_url_str_in_dev_client("door.relay_url", relay)?;
    }

    Ok(VerifiedKnockDoor {
        door_id,
        door_cbor,
        door,
        door_secret,
    })
}

/// Builds and signs `KnockPayload` against a pre-verified [`VerifiedKnockDoor`], computes
/// full-transcript 6-digit SAS, persists the pending `PenClientRecord` and device keys BEFORE
/// uploading, and submits the sealed drop.
#[allow(clippy::too_many_arguments)]
pub async fn submit_verified_pobox_knock(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    client: &RegistryClient,
    verified: VerifiedKnockDoor,
    raw_handle: &str,
    raw_device_name: &str,
    is_server: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubmittedKnock> {
    let VerifiedKnockDoor {
        door_id,
        door_cbor,
        door,
        door_secret,
    } = verified;
    let now_unix = unix_now_secs();
    door.verify_active_at(now_unix)?;

    if is_server && door.door_kind == DoorKind::AddOwnDevice {
        bail!("{OWN_DEVICE_SERVER_FLAG_ERR}");
    }

    ensure_joinable_pen(store, &door.group_id, &door.pen_slug)?;

    let handle = match door.door_kind {
        DoorKind::JoinPen => normalize_member_handle_for_write(raw_handle)?,
        DoorKind::AddOwnDevice => {
            if raw_handle.trim().is_empty() {
                RESERVED_OWN_DEVICE_HANDLE.to_owned()
            } else {
                normalize_member_handle(raw_handle)?
            }
        }
    };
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
        match parse_and_validate_relays(&door.relay_urls, allow_insecure_http) {
            Ok(urls) => urls,
            Err(err) => {
                tracing::warn!(
                    group_id = %door.group_id.to_hex(),
                    %err,
                    "ignoring invalid door relay URL hint(s) in DoorOpenPayload"
                );
                Vec::new()
            }
        }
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
        bail!("{DOOR_CLOSED_OR_USED_ERR}");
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

/// Parses a strict `hgd1.` door key, fetches and pin-verifies `DoorOpenPayload`, builds and signs
/// `KnockPayload`, computes full-transcript 6-digit SAS, persists the pending `PenClientRecord`
/// and device keys BEFORE uploading, and submits the sealed drop.
#[allow(clippy::too_many_arguments)]
pub async fn submit_pobox_knock(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    client: &RegistryClient,
    raw_key: &str,
    raw_handle: &str,
    raw_device_name: &str,
    is_server: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubmittedKnock> {
    let verified = fetch_and_verify_door_for_knock(client, raw_key).await?;
    submit_verified_pobox_knock(
        store,
        keychain,
        client,
        verified,
        raw_handle,
        raw_device_name,
        is_server,
        allow_insecure_http,
    )
    .await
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
    poll_knock_pickup_with_clock(
        client,
        sk_device,
        group_id,
        door_id,
        max_wait,
        poll_interval,
        door_recheck_interval,
        tokio::time::Instant::now,
        tokio::time::sleep,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn poll_knock_pickup_with_clock<FNow, FSleep, Fut>(
    client: &RegistryClient,
    sk_device: &Ed25519SecretKey,
    group_id: &GroupId,
    door_id: &[u8; POBOX_ID_LEN],
    max_wait: Duration,
    poll_interval: Duration,
    door_recheck_interval: Duration,
    mut now_fn: FNow,
    mut sleep_fn: FSleep,
) -> anyhow::Result<KnockWaitOutcome>
where
    FNow: FnMut() -> tokio::time::Instant,
    FSleep: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let start = now_fn();
    let deadline = start + max_wait;
    // `submit_pobox_knock` just confirmed the door is open, so start the recheck timer now.
    let mut last_door_check = start;
    let mut last_probe_err: Option<String> = None;
    loop {
        match client.probe_pen_exists(sk_device, group_id).await {
            Ok(Some(_)) => return Ok(KnockWaitOutcome::Approved),
            Ok(None) => {
                last_probe_err = None;
            }
            Err(err) if matches!(err.http_status(), Some(401 | 403 | 404)) => {
                last_probe_err = None;
            }
            Err(err) => {
                let msg = err.to_string();
                if last_probe_err.as_deref() != Some(msg.as_str()) {
                    tracing::warn!(
                        group_id = %group_id.to_hex(),
                        error = %msg,
                        "transient error while polling registry for knock approval"
                    );
                    last_probe_err = Some(msg);
                }
            }
        }

        let now = now_fn();
        let mut checked_door = false;
        if now.duration_since(last_door_check) >= door_recheck_interval {
            last_door_check = now;
            checked_door = true;
            if let Ok(None) = client.pobox_get_door_payload(door_id).await {
                if matches!(
                    client.probe_pen_exists(sk_device, group_id).await,
                    Ok(Some(_))
                ) {
                    return Ok(KnockWaitOutcome::Approved);
                }
                return Ok(KnockWaitOutcome::DoorClosedOrExpired);
            }
        }

        if now >= deadline {
            let door_closed = !checked_door
                && matches!(client.pobox_get_door_payload(door_id).await, Ok(None));
            if matches!(
                client.probe_pen_exists(sk_device, group_id).await,
                Ok(Some(_))
            ) {
                return Ok(KnockWaitOutcome::Approved);
            }
            return Ok(if door_closed {
                KnockWaitOutcome::DoorClosedOrExpired
            } else {
                KnockWaitOutcome::TimedOut
            });
        }
        let remaining = deadline.saturating_duration_since(now);
        sleep_fn(poll_interval.min(remaining)).await;
    }
}

// ---------------------------------------------------------------------------
// Fetching & decrypting door drops
// ---------------------------------------------------------------------------

/// One decrypted and cryptographically verified PO Box door drop awaiting typed SAS match.
#[derive(Debug, Clone)]
pub struct VerifiedPoboxDrop {
    pub drop_id: [u8; 32],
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

/// Decrypted door drops paired with invalid/tampered drop IDs skipped safely and pending/cap
/// counts for buffer display and single-use auto-close decisions.
#[derive(Debug, Clone)]
pub struct DoorDropsBatch {
    pub door_kind: DoorKind,
    pub drops: Vec<VerifiedPoboxDrop>,
    pub invalid_drop_count: usize,
    pub invalid_drop_ids: Vec<[u8; 32]>,
    pub total_raw_drops: usize,
    pub max_drops: u8,
}

/// Loads the opener's `StoredDoorSecret`, lists raw sealed drops from the registry, decrypts each
/// with `open_door_drop` (recording invalid/tampered drop IDs safely), and computes full-transcript
/// 6-digit SAS codes.
pub async fn fetch_and_verify_door_drops(
    keychain: &dyn HotKeychainStore,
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
    let mut invalid_drop_ids = Vec::new();
    for raw in raw_drops {
        let drop_id = compute_door_drop_id(&raw);
        let Ok(sealed) = HybridSealedBox::from_canonical_cbor(&raw) else {
            invalid_drop_count += 1;
            invalid_drop_ids.push(drop_id);
            continue;
        };
        let Ok(knock) = open_door_drop(&door, &secret.door_secret, &door_kp, &sealed) else {
            invalid_drop_count += 1;
            invalid_drop_ids.push(drop_id);
            continue;
        };
        let Ok(sas) = compute_door_sas(&door, &secret.door_open_payload_cbor, &knock) else {
            invalid_drop_count += 1;
            invalid_drop_ids.push(drop_id);
            continue;
        };
        let fingerprint = format_device_fingerprint(&knock.pk_device);
        drops.push(VerifiedPoboxDrop {
            drop_id,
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
        door_kind: door.door_kind,
        drops,
        invalid_drop_count,
        invalid_drop_ids,
        total_raw_drops,
        max_drops,
    })
}
