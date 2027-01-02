//! Unified PO Box onboarding operations (`open`, `knock`, `approve`, `close`) — Draft v5.
//!
//! Security invariants:
//! - Never logs `hgd1.` door keys, `door_secret`, or raw secret material.
//! - Uses strict `hgd1.<door_id>.<payload_pin>.<door_secret>` parsing with no legacy fallback.
//! - Binds `door_secret` inside `door_drop_aad` via `hogman_dag::pobox::{seal_door_drop, open_door_drop}`.
//! - Requires explicit operator confirmation of the 6-digit full-transcript SAS code
//!   on ALL `JoinPen` approvals and ALL `AddOwnDevice` approvals/forwards.
//! - Never closes a door or deletes local `DoorHybridKem` state when forwarding `AddOwnDevice` until
//!   `pobox_send_owner` succeeds.
//! - Resolves authoritative handle strictly from `DirectorySnapshot.members[sender_device_pubkey]`
//!   on owner-lane `DeviceAddRequest` approvals (never `knock.handle`) and always rejects `wants_host`.
//! - Persists crash-recovery directory backfill or `AddDevice` + `PUT /directory` strictly
//!   BEFORE calling `pobox_ack_owner` or `pobox_ack_door_drops`.
//! - Multi-device `JoinPen` doors stream knocks continuously against a pending unacknowledged
//!   buffer cap (`100` by default) rather than closing after a lifetime total; only `max_drops == 1`
//!   doors auto-close after one approval.

mod approve;
pub mod door_session;
mod knock;
pub mod workflow;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::crypto::random_bytes;
use hogman_dag::pobox::{
    DoorKind, DoorOpenPayload, DoorSecret, POBOX_DEFAULT_MAX_DROPS, POBOX_ID_LEN,
    POBOX_MAX_DROPS_LIMIT, POBOX_TTL_SECS, POBOX_VERSION,
};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, Ed25519Signature, GroupId,
    HybridKemKeyPair, HybridKemPublicKey, MAX_MEMBER_HANDLE_LEN, RESERVED_OWN_DEVICE_HANDLE,
    compute_owner_ek_hash, derive_pen_transport_key, normalize_member_handle,
    normalize_member_handle_for_write, validate_relay_url,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::registry_client::RegistryClient;
#[cfg(test)]
use crate::state::save_door_secret;
use crate::state::{
    ClientStore, HotKeychainStore, OwnerKeyVaultStore, PenClientRecord, StoredDoorSecret,
    delete_door_secret, encode_hybrid_kem_keypair, list_door_index, load_door_secret,
    save_door_secret_for_pen, sweep_expired_door_keys,
};

use super::directory::load_or_hydrate_directory;
use super::sync::{load_or_unwrap_verified_pen_gmk, sync_authority_state_from_registry};
use super::{
    collect_directory_relay_urls, load_or_init_master_seed, load_owner_secret_key_opt,
    load_verified_pen_gmk, resolve_pen, unix_now_secs,
};

pub use approve::{
    ForwardedDeviceAdd, OwnerRequestAction, OwnerRequestsBatch, PendingRestoreStatus,
    PoboxApprovedDevice, VerifiedOwnerDeviceAdd, ack_pobox_door_drops, approve_pobox_join_drop,
    approve_pobox_owner_own_device_drop, approve_pobox_owner_requests,
    backfill_join_drop_directory_if_missing, backfill_owner_own_device_directory_if_missing,
    forward_device_add_to_owner, inspect_pending_restore_for_handle, list_pobox_owner_requests,
    process_pobox_owner_request,
};
pub use knock::{
    DOOR_CLOSED_OR_USED_ERR, DoorDropsBatch, KnockWaitOutcome, OWN_DEVICE_HANDLE_FLAG_ERR,
    OWN_DEVICE_SERVER_FLAG_ERR, SubmittedKnock, VerifiedKnockDoor, VerifiedPoboxDrop,
    fetch_and_verify_door_drops, fetch_and_verify_door_for_knock, poll_knock_pickup,
    poll_knock_pickup_with_door_recheck, submit_pobox_knock, submit_verified_pobox_knock,
};

/// Maximum number of door drop IDs acknowledged per `POST .../drops/ack` request.
pub const POBOX_MAX_ACK_BATCH: usize = 256;

/// Default PO Box public door lifetime (1 hour).
pub const DEFAULT_POBOX_DOOR_TTL_SECS: i64 = 3_600;

/// Default lifetime for bare foreground auto-approve `hogman open` doors (15 minutes).
pub const DEFAULT_AUTO_APPROVE_DOOR_TTL_SECS: i64 = 900;

/// Hard maximum lifetime for foreground auto-approve `hogman open` doors (15 minutes).
pub const MAX_AUTO_APPROVE_DOOR_TTL_SECS: i64 = 900;

/// Default maximum cumulative approvals for foreground auto-approve `hogman open` doors.
pub const DEFAULT_AUTO_APPROVE_MAX_DROPS: u8 = 10;

/// Maximum invalid/corrupt drops tolerated before foreground auto-approve closes the door.
pub const AUTO_APPROVE_INVALID_DROP_CEILING: usize = 50;

/// Default polling interval for foreground auto-approve `hogman open` doors.
pub const AUTO_APPROVE_POLL_INTERVAL: Duration = Duration::from_millis(1200);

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
    "waiting for approval — run 'hogman status --sync' once approved";

// ---------------------------------------------------------------------------
// Startup sweep & duration parsing
// ---------------------------------------------------------------------------

/// Parses a 32-hex-character PO Box `door_id` into its 16-byte representation.
pub fn parse_door_id_hex(raw: &str) -> anyhow::Result<[u8; POBOX_ID_LEN]> {
    let bytes = hex::decode(raw.trim()).map_err(|e| anyhow::anyhow!("invalid door_id hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("door_id must be 16 bytes (32 hex chars)"))
}

/// Resolves the opener signing key (`sk_owner` for `JoinPen` doors or per-pen transport key
/// `sk_member` for `AddOwnDevice` doors), matching any locally stored `DoorOpenPayload.opener_pubkey`
/// when available.
pub fn resolve_door_opener_key(
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<Ed25519SecretKey> {
    let master_seed = load_or_init_master_seed(hot)?;
    let sk_member = derive_pen_transport_key(&master_seed, &group_id);
    let stored_opener = load_door_secret(hot, door_id)
        .ok()
        .flatten()
        .and_then(|s| DoorOpenPayload::from_canonical_cbor(&s.door_open_payload_cbor).ok())
        .map(|p| p.opener_pubkey);
    // Check member key match BEFORE touching owner custody so member AddOwnDevice doors never
    // prompt for or load sk_owner (`I-137`).
    if stored_opener == Some(sk_member.public_key()) {
        return Ok(sk_member);
    }
    let owner_sk_opt = load_owner_secret_key_opt(owner, group_id)?;
    Ok(match (stored_opener, owner_sk_opt) {
        (Some(op), Some(sk_o)) if sk_o.public_key() == op => sk_o,
        (Some(op), _) if sk_member.public_key() == op => sk_member,
        (_, Some(sk_o)) => sk_o,
        (_, None) => sk_member,
    })
}

/// Sweeps all expired ephemeral `DoorHybridKem` keychain slots indexed in `pobox_doors.json`
/// using the current wall-clock timestamp.
pub fn sweep_expired_doors(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
) -> anyhow::Result<usize> {
    Ok(sweep_expired_door_keys(store, keychain, unix_now_secs())?)
}

/// Formats a positive duration in seconds into a concise human-readable string
/// (e.g. `45s`, `10m`, `1h`, `1h30m`, `24h`, `7d`).
pub fn format_duration_brief(secs: i64) -> String {
    if secs <= 0 {
        return "0s".to_owned();
    }
    if secs % 86_400 == 0 {
        return format!("{}d", secs / 86_400);
    }
    if secs >= 86_400 {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3_600;
        return if hours > 0 {
            format!("{days}d{hours}h")
        } else {
            format!("{days}d")
        };
    }
    if secs % 3_600 == 0 {
        return format!("{}h", secs / 3_600);
    }
    if secs >= 3_600 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        return if mins > 0 {
            format!("{hours}h{mins}m")
        } else {
            format!("{hours}h")
        };
    }
    if secs >= 60 {
        let mins = (secs + 29) / 60;
        return format!("{mins}m");
    }
    format!("{secs}s")
}

/// Parses a PO Box door TTL (default `1h`; supports presets `10m`, `1h`, `24h`, `7d`, `<N>s/m/h/d`,
/// or bare integer seconds) and enforces `1..=POBOX_TTL_SECS`.
pub fn parse_pobox_door_ttl(raw: Option<&str>) -> anyhow::Result<i64> {
    let secs = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_POBOX_DOOR_TTL_SECS,
        Some("10m") => 600,
        Some("1h") => 3_600,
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
                bail!("invalid door duration '{s}' (expected 10m, 1h, 24h, 7d, or <N>[s|m|h|d])");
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

/// Validates `--code` strictly up front (`123456` or `123-456`).
pub fn validate_approve_code_format(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if parse_six_ascii_digits(trimmed).is_none() {
        bail!("invalid verification code format; expected 6 digits (e.g. 123456 or 123-456)");
    }
    Ok(trimmed.to_owned())
}

/// Resolves a unique, write-valid handle for an auto-approved joiner (`D-132` / `T-54`).
///
/// Collisions against active member handles, `owner_handle`, `dir.retired_handles`, or reserved
/// handles (`"own-device"`, `"owner"`) ALWAYS receive a fresh `-2`, `-3`, ... suffix (truncating
/// `<base>` cleanly to keep total length `<= MAX_MEMBER_HANDLE_LEN`), so auto-approve NEVER
/// overwrites an existing identity or restores a retired `member_id`.
pub fn resolve_auto_approve_handle(
    raw_handle: &str,
    dir: &DirectorySnapshot,
    owner_handle: &str,
) -> anyhow::Result<String> {
    if dir.handles_exhausted() {
        bail!(
            "cannot auto-approve new member in pen '{}': retired handles reached the 512-entry limit (handles_exhausted); resolve with `hogman pen recover --pen {} --clear-retired-handles`",
            dir.pen_slug,
            dir.pen_slug
        );
    }

    let mut taken: BTreeSet<String> = BTreeSet::new();
    taken.insert(RESERVED_OWN_DEVICE_HANDLE.to_owned());
    taken.insert("owner".to_owned());
    if let Ok(oh) = normalize_member_handle(owner_handle) {
        taken.insert(oh);
    }
    for profile in dir.members.values() {
        if let Ok(h) = normalize_member_handle(&profile.handle) {
            taken.insert(h);
        }
    }
    for retired in dir.retired_handles.keys() {
        if let Ok(h) = normalize_member_handle(retired) {
            taken.insert(h);
        }
    }

    let base = match normalize_member_handle(raw_handle) {
        Ok(norm) if norm != RESERVED_OWN_DEVICE_HANDLE && norm != "owner" => norm,
        _ => "member".to_owned(),
    };

    if !taken.contains(&base) && normalize_member_handle_for_write(&base).is_ok() {
        return Ok(base);
    }

    const MAX_SUFFIX_ATTEMPTS: u32 = 10_000;
    for n in 2..=MAX_SUFFIX_ATTEMPTS {
        let suffix = format!("-{n}");
        let max_base_len = MAX_MEMBER_HANDLE_LEN.saturating_sub(suffix.len());
        if max_base_len == 0 {
            break;
        }
        let truncated = &base[..base.len().min(max_base_len)];
        let trimmed = truncated.trim_end_matches(['-', '_']);
        let prefix = if trimmed.is_empty() {
            // `base` passed `normalize_member_handle`, so byte 0 is guaranteed ASCII `[a-z0-9]`.
            &base[..1]
        } else {
            trimmed
        };
        let candidate = format!("{prefix}{suffix}");
        if !taken.contains(&candidate) && normalize_member_handle_for_write(&candidate).is_ok() {
            return Ok(candidate);
        }
    }

    bail!(
        "could not allocate a unique handle for '{}'",
        hogman_client_core::sanitize_cli_display(raw_handle)
    )
}

/// Execution mode for opening a PO Box door (`D-132`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenDoorMode {
    ForegroundAutoApprove,
    ForegroundVerify,
    ForegroundOwnDevice,
    NonBlocking,
}

/// Resolved door-open mode, TTL, and drop cap validated before network I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenDoorModePolicy {
    pub mode: OpenDoorMode,
    pub ttl_secs: i64,
    pub effective_max_drops: Option<u8>,
}

/// Validates `--verify` / `--own-device` mutual exclusion, enforces the 15-minute auto-approve
/// TTL cap and default 10-drop cap, and computes the effective [`OpenDoorModePolicy`].
pub fn resolve_open_door_policy(
    verify: bool,
    own_device: bool,
    foreground_tty: bool,
    duration: Option<&str>,
    max_drops: Option<u8>,
) -> anyhow::Result<OpenDoorModePolicy> {
    if verify && own_device {
        bail!("--verify and --own-device cannot be combined");
    }
    let mode = if !foreground_tty {
        OpenDoorMode::NonBlocking
    } else if own_device {
        OpenDoorMode::ForegroundOwnDevice
    } else if verify {
        OpenDoorMode::ForegroundVerify
    } else {
        OpenDoorMode::ForegroundAutoApprove
    };
    let auto_approve = mode == OpenDoorMode::ForegroundAutoApprove;

    let ttl_secs = if auto_approve {
        let parsed = match duration {
            Some(raw) => parse_pobox_door_ttl(Some(raw))?,
            None => DEFAULT_AUTO_APPROVE_DOOR_TTL_SECS,
        };
        if parsed > MAX_AUTO_APPROVE_DOOR_TTL_SECS {
            bail!(
                "auto-approve doors are capped at 15m (got {}); use --verify for longer doors",
                format_duration_brief(parsed)
            );
        }
        parsed
    } else {
        parse_pobox_door_ttl(duration)?
    };
    let effective_max_drops = if auto_approve {
        Some(max_drops.unwrap_or(DEFAULT_AUTO_APPROVE_MAX_DROPS))
    } else {
        max_drops
    };

    Ok(OpenDoorModePolicy {
        mode,
        ttl_secs,
        effective_max_drops,
    })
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

/// Opens a PO Box public drop-slot door (`JoinPen` for active owner when `own_device == false`,
/// or `AddOwnDevice` for any active pen member or owner when `own_device == true`), persists
/// its ephemeral `DoorHybridKem` state locally, and rolls back the local secret immediately if
/// uploading the door to `hogman-registry` fails.
///
/// Bare `open` (`own_device == false`) is strictly owner-only: calling it on a non-owner device
/// fails closed with an actionable `--own-device` hint.
///
/// When `own_device == true`, NEVER loads or unlocks `sk_owner` (`HGO1` vault stays locked), signs
/// `DoorKind::AddOwnDevice` with `sk_transport`, and enforces `max_drops == 1`.
///
/// When `max_drops` is `None`, resolves the default **after** Layer-0 sync:
/// `POBOX_DEFAULT_MAX_DROPS` (`100`) for `JoinPen` and `1` for `AddOwnDevice`. When `Some(n)` is
/// provided, validates `1..=POBOX_MAX_DROPS_LIMIT` upfront and fails closed if `own_device == true`
/// with `n != 1`.
#[allow(clippy::too_many_arguments)]
pub async fn open_pobox_door(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_or_group_id: &str,
    ttl_secs: i64,
    max_drops: Option<u8>,
    own_device: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<OpenedPoboxDoor> {
    if !(1..=POBOX_TTL_SECS).contains(&ttl_secs) {
        bail!("door TTL {ttl_secs}s must be in 1..={POBOX_TTL_SECS}s");
    }
    if let Some(n) = max_drops {
        validate_max_drops(n)?;
    }
    let rec = resolve_pen(store, pen_or_group_id)?.clone();
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    open_pobox_door_with_client(
        store, hot, owner, &client, &rec, ttl_secs, max_drops, own_device,
    )
    .await
}

/// Same as [`open_pobox_door`] using an explicit [`RegistryClient`] and [`PenClientRecord`].
#[allow(clippy::too_many_arguments)]
pub async fn open_pobox_door_with_client(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    rec: &PenClientRecord,
    ttl_secs: i64,
    max_drops: Option<u8>,
    own_device: bool,
) -> anyhow::Result<OpenedPoboxDoor> {
    if !(1..=POBOX_TTL_SECS).contains(&ttl_secs) {
        bail!("door TTL {ttl_secs}s must be in 1..={POBOX_TTL_SECS}s");
    }
    if let Some(n) = max_drops {
        validate_max_drops(n)?;
    }

    // Fail closed BEFORE any network call when bare `hogman open` (`own_device == false`) is
    // invoked on a non-owner device (metadata-only check; never unlocks `HGO1`).
    let owner_info = owner.inspect_owner_state(rec.group_id)?;
    let local_pk_owner_hint = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten()
        .map_or(rec.pk_owner, |st| st.pk_owner());
    let maybe_active_owner = owner_info.active_pk_owner == Some(local_pk_owner_hint);
    let has_staged_owner_key = owner_info
        .staged_sk
        .as_ref()
        .is_some_and(|s| s.pending_pk_owner == Some(local_pk_owner_hint));
    if !own_device && !maybe_active_owner && !has_staged_owner_key {
        bail!(
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen {}",
            rec.pen_slug
        );
    }

    // Enforce at most one open door per pen on this device. Sweep expired local doors first and
    // verify whether any still-unexpired local door for this pen is still live on the registry.
    let now_check = unix_now_secs();
    let _ = sweep_expired_door_keys(store, hot, now_check)?;
    let target_gid_hex = rec.group_id.to_hex();
    for entry in list_door_index(store)? {
        if entry.group_id_hex != target_gid_hex || entry.expires_at_unix <= now_check {
            continue;
        }
        let Ok(bytes) = hex::decode(&entry.door_id_hex) else {
            continue;
        };
        let Ok(existing_id): Result<[u8; POBOX_ID_LEN], _> = bytes.try_into() else {
            continue;
        };
        let rem = format_duration_brief(entry.expires_at_unix - now_check);
        match client.pobox_get_door_payload(&existing_id).await {
            Ok(None) => {
                // Already closed or expired remotely — clean up stale local secret and allow open.
                let _ = delete_door_secret(store, hot, &existing_id);
            }
            Ok(Some(_)) => {
                bail!(
                    "pen '{}' already has an open door ({rem} left); run `hogman open --show --pen {}` to view its key, or `hogman open --close --pen {}` to close it",
                    rec.pen_slug,
                    rec.pen_slug,
                    rec.pen_slug
                );
            }
            Err(err) => {
                bail!(
                    "pen '{}' already has a locally tracked open door ({rem} left) and could not verify its status ({err}); run `hogman open --show --pen {}` to view its key, or `hogman open --close --pen {}` to close it",
                    rec.pen_slug,
                    rec.pen_slug,
                    rec.pen_slug
                );
            }
        }
    }

    let master_seed = load_or_init_master_seed(hot)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    let owner_sk_opt = if !own_device && maybe_active_owner {
        load_owner_secret_key_opt(owner, rec.group_id)?
    } else {
        None
    };
    let sync_sk = owner_sk_opt.as_ref().unwrap_or(&sk_transport);

    let (state, _) =
        sync_authority_state_from_registry(store, client, sync_sk, &rec.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman pen recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before opening a door",
            rec.pen_slug
        );
    }

    if load_verified_pen_gmk(hot, &state).is_err() {
        let _ = load_or_unwrap_verified_pen_gmk(store, hot, client, &sk_transport, &state).await;
    }

    let is_active_owner = owner_info.active_pk_owner == Some(state.pk_owner());
    // Re-check owner match against freshly synced `state.pk_owner()` in case ownership just
    // rotated to this device since the cached local log (skipped when `own_device == true` so
    // `hogman open --own-device` NEVER unlocks the `HGO1` owner vault).
    let owner_sk_opt = if own_device {
        None
    } else {
        match owner_sk_opt {
            Some(sk) => Some(sk),
            None if is_active_owner => load_owner_secret_key_opt(owner, rec.group_id)?,
            None => None,
        }
    };
    let (door_kind, opener_sk) = if own_device {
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
    } else {
        match owner_sk_opt {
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
                bail!(
                    "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen {}",
                    rec.pen_slug
                );
            }
        }
    };

    let effective_max_drops = match (door_kind, max_drops) {
        (DoorKind::JoinPen, Some(n)) => n,
        (DoorKind::JoinPen, None) => POBOX_DEFAULT_MAX_DROPS,
        (DoorKind::AddOwnDevice, None | Some(1)) => 1,
        (DoorKind::AddOwnDevice, Some(n)) => {
            bail!("AddOwnDevice doors only support max_drops = 1 (got {n})");
        }
    };

    let hydrated = load_or_hydrate_directory(store, hot, &state, Some(client), &opener_sk).await?;

    // Non-owner AddOwnDevice doors must verify `owner_ek` so `hogman approve` can seal to `pobox/owner`.
    // Owner-opened AddOwnDevice doors approve directly on this device without `pobox/owner` sealing.
    if door_kind == DoorKind::AddOwnDevice && !is_active_owner {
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
        max_drops: effective_max_drops,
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
    save_door_secret_for_pen(store, hot, &stored)?;

    if let Err(err) = client
        .pobox_open_door(&opener_sk, &rec.group_id, &payload)
        .await
    {
        let _ = delete_door_secret(store, hot, &door_id);
        return Err(err.into());
    }

    if door_kind == DoorKind::JoinPen {
        let _ = crate::ops::cert_grants::migrate_legacy_finite_cert_grants_best_effort_ref(
            store,
            &state,
            client,
            &opener_sk,
        )
        .await;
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
        max_drops: effective_max_drops,
    })
}

/// Reconstructs an [`OpenedPoboxDoor`] (including its `hgd1.` door key and `qr_text`) strictly
/// on demand from the local `0600` [`StoredDoorSecret`] in `keychain`.
///
/// Returns `Ok(None)` when no local secret is stored for `door_id`. Never writes secrets to
/// `pobox_doors.json` or logs secret material.
pub fn reconstruct_persisted_door(
    store: &ClientStore,
    hot: &dyn HotKeychainStore,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<Option<OpenedPoboxDoor>> {
    let Some(stored) = load_door_secret(hot, door_id)? else {
        return Ok(None);
    };
    if stored.group_id != group_id || stored.door_id != *door_id {
        bail!("stored door secret does not match expected pen or door_id");
    }
    let payload = DoorOpenPayload::from_canonical_cbor(&stored.door_open_payload_cbor)?;
    payload.verify()?;
    if payload.group_id != group_id || payload.door_id != *door_id {
        bail!("stored door payload does not match expected pen or door_id");
    }
    let door_key = payload.format_door_key(&stored.door_secret)?;
    let qr_text = door_key.clone();
    let (pen_slug, pen_apex) = match store.get_pen(&group_id) {
        Some(rec) => (rec.pen_slug.clone(), rec.pen_apex.clone()),
        None => (payload.pen_slug.clone(), payload.pen_apex.clone()),
    };
    Ok(Some(OpenedPoboxDoor {
        door_id: *door_id,
        group_id,
        pen_slug,
        pen_apex,
        door_kind: payload.door_kind,
        door_key,
        qr_text,
        expires_at_unix: payload.expires_at_unix,
        max_drops: payload.max_drops,
    }))
}

/// Closes a PO Box public door on the registry and ALWAYS deletes its local ephemeral door secret.
///
/// Returns `Ok(true)` if the remote door existed and was closed (`204`), `Ok(false)` if it was
/// already closed or expired (`404`), and propagates non-404 remote errors after wiping the local
/// door secret.
pub async fn close_pobox_door(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    client: &RegistryClient,
    sk_opener: &Ed25519SecretKey,
    group_id: &GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<bool> {
    let remote_res = client.pobox_close_door(sk_opener, group_id, door_id).await;
    delete_door_secret(store, hot, door_id)?;
    Ok(remote_res?)
}

/// Convenience helper returning `POBOX_DEFAULT_MAX_DROPS` (`100` pending buffer) when caller omits `max_drops`.
pub fn default_max_drops() -> u8 {
    POBOX_DEFAULT_MAX_DROPS
}

/// Verifies that `dir.owner_ek` matches the Layer-0 `owner_ek_hash` commitment in constant time.
pub(super) fn verify_directory_owner_ek<'a>(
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
        bail!(
            "pen '{pen_slug}' directory owner encryption key does not match the pen's committed key; run `hogman status --sync --pen {pen_slug}`"
        );
    }
    Ok((dir_ek, expected_ek_hash))
}
