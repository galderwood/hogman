//! Reusable Layer-0 membership revocation (`kick_devices` / `kick_device`) and device
//! fingerprint formatting shared between `hogman` CLI commands and `hogman vt100`
//! (`#4664`, `#4665` §5, `#4680` §4).

use std::collections::BTreeSet;

use anyhow::bail;
use serde::Serialize;

use hogman_client_core::sanitize_cli_display;
use hogman_dag::{
    Ed25519PublicKey, Gmk, GroupId, LogOp, MAX_ADDITIONAL_REVOKE_DEVICES, PROTOCOL_VERSION,
    RevokeDeviceOp, SigAlg, UnsignedLogEntry, compute_key_commit, encrypt_directory,
    normalize_member_handle, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{ClientStore, HotKeychainStore, OwnerKeyVaultStore};

use super::directory::load_or_hydrate_directory;
use super::resolve::{
    ResolvedDeviceCandidate, active_devices_for_handle, list_active_device_candidates,
};
use super::sync::sync_authority_state_from_registry;
use super::{
    ensure_owner_ek_on_directory, load_owner_secret_key, resolve_pen, store_pen_gmk, unix_now_secs,
};

/// Formats the first 16 uppercase hex characters of a device public key as
/// `XXXX-XXXX-XXXX-XXXX` for operator verification prompts.
pub fn format_device_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!(
        "{}-{}-{}-{}",
        &hex_str[0..4],
        &hex_str[4..8],
        &hex_str[8..12],
        &hex_str[12..16]
    )
}

/// Result of atomic Owner `RevokeDevice` (single or batch) with ONE `GMK` rotation.
#[derive(Debug, Clone, Serialize)]
pub struct KickDeviceOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub revoked_device: Ed25519PublicKey,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub gmk_epoch: u64,
    pub gmk_rotated: bool,
    pub entry_seq: u64,
    pub registry_synced: bool,
}

/// Hydrated Layer-0 + Layer-1 directory snapshot prepared for `hogman kick` target resolution,
/// interactive `--device` picking, and hoisted owner-handle protection (`#6371`, `#6372`, `#6374`).
#[derive(Debug, Clone)]
pub struct PreparedKickState {
    pub pen_slug: String,
    pub owner_device_pubkey: Ed25519PublicKey,
    pub owner_handle: Option<String>,
    pub active_devices: Vec<ResolvedDeviceCandidate>,
}

/// Syncs Layer-0 verified state + hydrates the directory for `hogman kick`, returning the local
/// active owner device pubkey, verified normalized owner handle (if present in the directory),
/// and all Layer-0-active devices.
pub async fn prepare_kick_state_with_owner_info(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_slug: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedKickState> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, hot, &state, Some(&client), &sk_owner).await?;
    let owner_handle = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .and_then(|p| normalize_member_handle(&p.handle).ok());
    let active_devices = list_active_device_candidates(&state, &hydrated.snapshot);
    Ok(PreparedKickState {
        pen_slug: rec.pen_slug,
        owner_device_pubkey: rec.device_pubkey,
        owner_handle,
        active_devices,
    })
}

/// Atomically revokes one or more devices (`1..=65`) from `pen_slug` in ONE single
/// `LogOp::RevokeDevice` with ONE `GMK` rotation, ONE `recovery_wrap`, ONE wrap upload strictly
/// to surviving active devices, and ONE `DirectorySnapshot` update preserving `owner_ek`
/// (`#4664`, `#4665` §5, `#4680` §4, `#6372`, `#6374`).
///
/// When `expected_handle` is `Some(handle)` (whole-member kick), re-syncs Layer-0 and
/// re-hydrates the directory right before signing to enforce:
/// 1. Hoisted owner-handle fail-closed guard (refuses if owner handle is missing or matches).
/// 2. Commit-time TOCTOU device-set equality (`live_pks == expected_pks`) so any concurrent
///    device join or revocation during confirmation aborts fail-closed without signing.
pub async fn kick_devices_checked(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_slug: &str,
    device_pubkeys: &[Ed25519PublicKey],
    expected_handle: Option<&str>,
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    if device_pubkeys.is_empty() {
        bail!("must specify at least one device public key to revoke");
    }
    let mut unique_pks = Vec::with_capacity(device_pubkeys.len());
    let mut seen = BTreeSet::new();
    for &pk in device_pubkeys {
        if seen.insert(pk) {
            unique_pks.push(pk);
        }
    }
    let first_pk = unique_pks[0];
    let additional_pks: BTreeSet<Ed25519PublicKey> = unique_pks[1..].iter().copied().collect();
    if additional_pks.len() > MAX_ADDITIONAL_REVOKE_DEVICES {
        bail!(
            "cannot atomically revoke {} devices in one RevokeDevice op (maximum is {})",
            unique_pks.len(),
            MAX_ADDITIONAL_REVOKE_DEVICES + 1
        );
    }

    let expected_norm_handle = match expected_handle {
        Some(raw) => {
            let trimmed = raw.trim();
            let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
            Some(normalize_member_handle(stripped)?)
        }
        None => None,
    };

    let rec = resolve_pen(store, pen_slug)?.clone();
    // S1 (`#4680` §4): Refuse revoking the active local owner device even by explicit 64-hex pubkey.
    if unique_pks.contains(&rec.device_pubkey) {
        bail!("cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys");
    }
    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (mut state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;

    // Hydrate the latest verified directory using the pre-kick AuthorityState, current GMK,
    // and registry client BEFORE rotating GMK so kicking never wipes shares or owner_ek, and
    // so whole-member commit-time TOCTOU verification checks the latest active device set.
    let mut dir_snap = load_or_hydrate_directory(store, hot, &state, Some(&client), &sk_owner)
        .await?
        .snapshot;

    if let Some(ref norm_handle) = expected_norm_handle {
        let live_owner_handle = dir_snap
            .members
            .get(&rec.device_pubkey)
            .and_then(|p| normalize_member_handle(&p.handle).ok());
        let Some(ref resolved_owner_handle) = live_owner_handle else {
            bail!(
                "refusing whole-member kick: unable to verify the owner's own handle from the pen directory; revoke devices individually via 'hogman kick @<handle>/<device>' or 'hogman kick <64-hex>'"
            );
        };
        if resolved_owner_handle == norm_handle {
            bail!(
                "refusing to kick the owner's own handle '@{norm_handle}'; revoke individual secondary owner devices explicitly via 'hogman kick @{norm_handle}/<device>' or 'hogman kick {norm_handle} --device' (or run 'hogman pen recover' to rotate owner keys)"
            );
        }
        let live_pks: BTreeSet<Ed25519PublicKey> =
            active_devices_for_handle(&state, &dir_snap, norm_handle)
                .into_iter()
                .map(|(pk, _)| pk)
                .collect();
        if live_pks != seen {
            bail!(
                "active devices for '@{norm_handle}' changed while awaiting confirmation (expected {}, now {}); re-run 'hogman kick {norm_handle}' to review the updated device list",
                seen.len(),
                live_pks.len(),
            );
        }
    }

    for pk in &unique_pks {
        if !state.active_devices().contains_key(pk) {
            bail!(
                "device {} is not an active device in pen '{}'",
                pk.to_hex(),
                rec.pen_slug
            );
        }
    }
    let mut pks_to_remove = unique_pks.clone();
    for &pk in dir_snap.members.keys() {
        if state.revoked_pubkeys().contains(&pk) && !seen.contains(&pk) {
            pks_to_remove.push(pk);
        }
    }
    dir_snap.remove_devices_and_retire_phase_b_handles(&pks_to_remove, unix_now_secs());
    ensure_owner_ek_on_directory(owner, &state, &mut dir_snap, rec.directory.as_ref())?;
    if dir_snap.pen_slug_binding.is_none()
        && let Ok(binding) = hogman_dag::sign_pen_slug_binding(
            &sk_owner,
            rec.group_id,
            state.owner_epoch(),
            &rec.pen_slug,
        )
    {
        dir_snap.pen_slug_binding = Some(binding);
    }
    // L4 (B3): Sign ONLY owner-authenticated `rec.owner_signed_relay_urls` (never launder unsigned
    // registry `rec.allowed_relay_urls` into the owner-signed DirectorySnapshot).
    if dir_snap.allowed_relay_urls.is_empty() && !rec.owner_signed_relay_urls.is_empty() {
        dir_snap.allowed_relay_urls =
            super::collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }

    let new_gmk = Gmk::generate()?;
    let owner_epoch = state.owner_epoch();
    let next_gmk_epoch = state.gmk_epoch() + 1;
    let next_seq = state.head_seq() + 1;
    let key_commit = compute_key_commit(&rec.group_id, owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let enc_dir = encrypt_directory(
        &new_gmk,
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        next_seq,
        &sk_owner.public_key(),
        &dir_snap,
    )?;

    let revoke_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(state.ek_recovery().wrap_alg),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: first_pk,
            additional_device_pubkeys: additional_pks,
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
        })),
    }
    .sign(&sk_owner)?;

    state.apply_entry(revoke_entry.clone(), None)?;

    let mut wraps = Vec::with_capacity(state.active_devices().len());
    for (dev_pk, dev_rec) in state.active_devices() {
        let wrapped = wrap_gmk(
            &new_gmk,
            &dev_rec.ek,
            &rec.group_id,
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
        )?;
        wraps.push(WrapUpload::from_wrapped_gmk(
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
            &wrapped,
        )?);
    }

    store.persist_pending_op_if_pen_active(&revoke_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &revoke_entry, None, &wraps)
        .await?;
    store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;

    let self_revoked = unique_pks.contains(&rec.device_pubkey);
    let pen_slug_for_clear = rec.pen_slug.clone();
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.gmk_epoch = state.gmk_epoch();
            updated_rec.directory_seq = 0;
            updated_rec.directory = Some(dir_snap);
            updated_rec.reset_host_shares_for_new_epoch();
            updated_rec.reconcile_share_pins_with_state(&state);
            Ok(())
        },
        |_updated_rec, root_dir| {
            store_pen_gmk(hot, rec.group_id, &new_gmk)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
            if self_revoked {
                crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                    root_dir,
                    &pen_slug_for_clear,
                    allow_insecure_http,
                );
            }
            Ok(())
        },
    )?;

    if !self_revoked {
        let _ = super::cert_grants::migrate_legacy_finite_cert_grants_best_effort(
            store, &mut state, &client, &sk_owner,
        )
        .await;
    }

    Ok(KickDeviceOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        revoked_device: first_pk,
        revoked_devices: unique_pks,
        gmk_epoch: next_gmk_epoch,
        gmk_rotated: true,
        entry_seq: revoke_entry.body.seq,
        registry_synced: true,
    })
}

/// Atomically revokes one or more devices (`1..=65`) from `pen_slug` without whole-member handle
/// set checking, delegating to [`kick_devices_checked`].
pub async fn kick_devices(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_slug: &str,
    device_pubkeys: &[Ed25519PublicKey],
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    Box::pin(kick_devices_checked(
        store,
        hot,
        owner,
        pen_slug,
        device_pubkeys,
        None,
        allow_insecure_http,
    ))
    .await
}

/// Revokes a single `device_pubkey_hex` from `pen_slug`, delegating to [`kick_devices`].
pub async fn kick_device(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_slug: &str,
    device_pubkey_hex: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    let target_pk = Ed25519PublicKey::from_hex(device_pubkey_hex)?;
    kick_devices(store, hot, owner, pen_slug, &[target_pk], allow_insecure_http).await
}

const MAX_ATOMIC_KICK_DEVICES: usize = MAX_ADDITIONAL_REVOKE_DEVICES + 1;

/// Parsed user kick target specification (`#6371`, `#6372`, `#6374`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KickTargetSpec {
    /// `kick alice` / `kick @alice`: revoke ALL active devices of a member.
    WholeMember { raw_handle: String },
    /// `kick alice --device`: pick one active device (interactive picker / non-TTY fail-closed).
    PickMemberDevice { raw_handle: String },
    /// `kick @alice/laptop` or `kick alice --device laptop|<16..64-hex>`.
    MemberDevice {
        raw_handle: String,
        raw_device: String,
    },
    /// `kick <64-hex>` or `kick --device <64-hex>`.
    ExactPubkey { pubkey: Ed25519PublicKey },
    /// `kick --device <non-64-hex-no-slash>` with no positional handle (fail-closed + hint).
    BareDeviceWithoutHandle { raw_device: String },
}

/// Risk classification driving confirmation escalation (`KICK` vs `[y/N]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KickRiskAssessment {
    pub any_host: bool,
    pub any_owner_handle: bool,
    pub require_exact_kick_confirmation: bool,
}

impl KickRiskAssessment {
    pub fn assess(
        selected: &[ResolvedDeviceCandidate],
        owner_handle: Option<&str>,
        is_whole_member: bool,
    ) -> Self {
        let any_host = selected.iter().any(|c| c.is_host);
        let any_owner_handle = selected
            .iter()
            .any(|c| is_owner_handle_candidate(c, owner_handle));
        let require_exact_kick_confirmation =
            any_host || any_owner_handle || (is_whole_member && selected.len() > 1);
        Self {
            any_host,
            any_owner_handle,
            require_exact_kick_confirmation,
        }
    }
}

/// Headless resolution outcome of [`resolve_kick_target`].
#[derive(Debug, Clone)]
pub enum KickResolution {
    /// Ready to confirm and revoke.
    Selected {
        devices: Vec<ResolvedDeviceCandidate>,
        expected_handle: Option<String>,
        risk: KickRiskAssessment,
    },
    /// Caller must present a device picker over `pickable` (or fail closed when non-interactive).
    NeedsDevicePick {
        handle: String,
        pickable: Vec<ResolvedDeviceCandidate>,
    },
}

fn is_exact_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn strip_optional_leading_at(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_prefix('@').unwrap_or(trimmed)
}

fn parse_handle_slash_device(raw: &str) -> anyhow::Result<(String, String)> {
    let (h_raw, d_raw) = raw.split_once('/').expect("caller verified '/'");
    if d_raw.contains('/') {
        bail!(
            "invalid device target '{}'; expected '@<handle>/<device>'",
            sanitize_cli_display(raw)
        );
    }
    let h = h_raw.trim();
    let d = d_raw.trim();
    if h.is_empty() || d.is_empty() {
        bail!(
            "invalid device target '{}'; expected '@<handle>/<device>'",
            sanitize_cli_display(raw)
        );
    }
    Ok((h.to_owned(), d.to_owned()))
}

fn parse_exact_pk(raw: &str) -> anyhow::Result<Ed25519PublicKey> {
    let pk = Ed25519PublicKey::from_hex(&raw.to_ascii_lowercase())?;
    pk.validate()?;
    Ok(pk)
}

/// Parses `(target, device)` arguments into a structured [`KickTargetSpec`].
pub fn parse_kick_target(
    pen: &str,
    target: Option<String>,
    device: Option<Option<String>>,
) -> anyhow::Result<KickTargetSpec> {
    match (target, device) {
        (None, None) => bail!(
            "pass a target member handle (`alice` / `@alice`), single device (`@alice/laptop`), or 64-hex pubkey (e.g. `hogman kick --pen {} alice`)",
            sanitize_cli_display(pen)
        ),
        (None, Some(None)) => bail!(
            "pass a member handle with `--device` (e.g. `hogman kick --pen {} alice --device`)",
            sanitize_cli_display(pen)
        ),
        (None, Some(Some(raw_d))) => {
            let d = raw_d.trim();
            if d.is_empty() {
                bail!("--device selector must not be empty");
            }
            if is_exact_64_hex(d) {
                Ok(KickTargetSpec::ExactPubkey { pubkey: parse_exact_pk(d)? })
            } else if d.contains('/') {
                let (raw_handle, raw_device) = parse_handle_slash_device(d)?;
                Ok(KickTargetSpec::MemberDevice { raw_handle, raw_device })
            } else {
                Ok(KickTargetSpec::BareDeviceWithoutHandle { raw_device: d.to_owned() })
            }
        }
        (Some(raw_t), dev_opt) => {
            let t = raw_t.trim();
            if t.is_empty() {
                bail!("kick target must not be empty");
            }
            if is_exact_64_hex(t) {
                if dev_opt.is_some() {
                    bail!(
                        "cannot combine exact 64-hex pubkey target '{}' with `--device`",
                        sanitize_cli_display(t)
                    );
                }
                return Ok(KickTargetSpec::ExactPubkey { pubkey: parse_exact_pk(t)? });
            }
            if t.contains('/') {
                if dev_opt.is_some() {
                    bail!(
                        "cannot combine '@handle/device' target '{}' with `--device`; use either '{}' or `hogman kick <handle> --device <device>`",
                        sanitize_cli_display(t),
                        sanitize_cli_display(t),
                    );
                }
                let (raw_handle, raw_device) = parse_handle_slash_device(t)?;
                return Ok(KickTargetSpec::MemberDevice { raw_handle, raw_device });
            }
            match dev_opt {
                None => Ok(KickTargetSpec::WholeMember { raw_handle: t.to_owned() }),
                Some(None) => Ok(KickTargetSpec::PickMemberDevice { raw_handle: t.to_owned() }),
                Some(Some(raw_d)) => {
                    let d = raw_d.trim();
                    if d.is_empty() {
                        bail!("--device selector must not be empty");
                    }
                    Ok(KickTargetSpec::MemberDevice {
                        raw_handle: t.to_owned(),
                        raw_device: d.to_owned(),
                    })
                }
            }
        }
    }
}

fn active_devices_matching_handle(
    prepared: &PreparedKickState,
    norm_handle: &str,
) -> Vec<ResolvedDeviceCandidate> {
    prepared
        .active_devices
        .iter()
        .filter(|c| {
            c.handle
                .as_deref()
                .and_then(|h| normalize_member_handle(h).ok())
                .is_some_and(|h| h == norm_handle)
        })
        .cloned()
        .collect()
}

fn active_devices_matching_name<'a>(
    prepared: &'a PreparedKickState,
    raw_name: &str,
) -> Vec<&'a ResolvedDeviceCandidate> {
    prepared
        .active_devices
        .iter()
        .filter(|c| {
            c.device_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(raw_name))
        })
        .collect()
}

fn format_missing_handle_error(prepared: &PreparedKickState, raw_query: &str) -> anyhow::Error {
    let safe_q = sanitize_cli_display(raw_query);
    let safe_pen = sanitize_cli_display(&prepared.pen_slug);
    let name_matches = active_devices_matching_name(prepared, raw_query);
    if !name_matches.is_empty() {
        let non_self: Vec<&ResolvedDeviceCandidate> = name_matches
            .iter()
            .copied()
            .filter(|c| c.device_pubkey != prepared.owner_device_pubkey)
            .collect();
        if non_self.is_empty() {
            return anyhow::anyhow!(
                "no member handle '{safe_q}' found in pen '{safe_pen}' (device '{safe_q}' is the active owner device; use 'hogman pen recover' to rotate owner keys)"
            );
        }
        if non_self.len() == 1 {
            let c = non_self[0];
            if let (Some(h), Some(d)) = (c.handle.as_deref(), c.device_name.as_deref()) {
                let sh = sanitize_cli_display(h);
                let sd = sanitize_cli_display(d);
                return anyhow::anyhow!(
                    "no member handle '{safe_q}' found in pen '{safe_pen}' (did you mean 'hogman kick @{sh}/{sd}' or 'hogman kick {sh} --device {sd}'?)"
                );
            }
        }
        let listing = non_self
            .iter()
            .map(|c| {
                let h = sanitize_cli_display(c.handle.as_deref().unwrap_or("<unknown>"));
                let d = sanitize_cli_display(c.device_name.as_deref().unwrap_or("<unknown>"));
                format!("@{h}/{d}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        return anyhow::anyhow!(
            "no member handle '{safe_q}' found in pen '{safe_pen}' (found device(s): {listing} — run 'hogman kick @<handle>/<device>' or 'hogman kick <handle> --device <name>' to revoke a single device)"
        );
    }
    anyhow::anyhow!("no active member handle '{safe_q}' found in pen '{safe_pen}'")
}

/// Returns `true` when `cand` belongs to the owner's handle (failing safe to `true` when the
/// owner's own handle cannot be verified from the directory).
pub fn is_owner_handle_candidate(
    cand: &ResolvedDeviceCandidate,
    owner_handle: Option<&str>,
) -> bool {
    match owner_handle {
        None => true,
        Some(oh) => cand
            .handle
            .as_deref()
            .and_then(|h| normalize_member_handle(h).ok())
            .is_some_and(|h| h == oh),
    }
}

/// Narrows `candidates` by a `--device` selector (16..=64-hex pubkey prefix or case-insensitive
/// device name), failing closed on zero or ambiguous matches.
pub fn narrow_kick_candidates(
    candidates: &[ResolvedDeviceCandidate],
    raw_device: &str,
) -> anyhow::Result<Vec<ResolvedDeviceCandidate>> {
    let trimmed = raw_device.trim();
    if trimmed.is_empty() {
        bail!("--device selector must not be empty");
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_hex_selector =
        (16..=64).contains(&lower.len()) && lower.bytes().all(|b| b.is_ascii_hexdigit());

    let mut matched = Vec::new();
    for c in candidates {
        if is_hex_selector && c.device_pubkey.to_hex().starts_with(&lower) {
            matched.push(c.clone());
            continue;
        }
        if c.device_name
            .as_deref()
            .is_some_and(|dn| dn.eq_ignore_ascii_case(trimmed))
        {
            matched.push(c.clone());
        }
    }
    match matched.len() {
        0 => bail!(
            "no active device for this target matches --device '{}'",
            sanitize_cli_display(trimmed)
        ),
        1 => Ok(matched),
        _ => bail!(
            "--device '{}' matched {} devices; pass the exact 64-hex pubkey",
            sanitize_cli_display(trimmed),
            matched.len()
        ),
    }
}

fn resolve_member_handle_devices(
    prepared: &PreparedKickState,
    raw_handle: &str,
) -> anyhow::Result<(String, Vec<ResolvedDeviceCandidate>)> {
    let stripped = strip_optional_leading_at(raw_handle);
    let norm_handle = match normalize_member_handle(stripped) {
        Ok(h) => h,
        Err(_) => return Err(format_missing_handle_error(prepared, stripped)),
    };
    let devices = active_devices_matching_handle(prepared, &norm_handle);
    if devices.is_empty() {
        return Err(format_missing_handle_error(prepared, stripped));
    }
    Ok((norm_handle, devices))
}

/// Resolves a parsed [`KickTargetSpec`] against [`PreparedKickState`], enforcing hoisted
/// owner-handle protection, self-kick refusal, batch size limits, and risk classification.
pub fn resolve_kick_target(
    prepared: &PreparedKickState,
    spec: KickTargetSpec,
) -> anyhow::Result<KickResolution> {
    let (devices, expected_handle) = match spec {
        KickTargetSpec::BareDeviceWithoutHandle { raw_device } => {
            let stripped = strip_optional_leading_at(&raw_device);
            if let Ok(norm_h) = normalize_member_handle(stripped)
                && !active_devices_matching_handle(prepared, &norm_h).is_empty()
            {
                let sh = sanitize_cli_display(&norm_h);
                bail!(
                    "'--device' expects a device selector after the member handle; to pick a device for '@{sh}', run `hogman kick {sh} --device` or `hogman kick {sh} --device <name>`"
                );
            }
            let non_self: Vec<&ResolvedDeviceCandidate> =
                active_devices_matching_name(prepared, &raw_device)
                    .into_iter()
                    .filter(|c| c.device_pubkey != prepared.owner_device_pubkey)
                    .collect();
            if non_self.len() == 1
                && let (Some(h), Some(d)) = (
                    non_self[0].handle.as_deref(),
                    non_self[0].device_name.as_deref(),
                )
            {
                let (sh, sd) = (sanitize_cli_display(h), sanitize_cli_display(d));
                bail!(
                    "pass a member handle with '--device' (did you mean `hogman kick @{sh}/{sd}` or `hogman kick {sh} --device {sd}`?)"
                );
            }
            bail!(
                "pass a member handle with `--device` (e.g. `hogman kick --pen {} alice --device <name>`), or pass an exact 64-hex pubkey",
                sanitize_cli_display(&prepared.pen_slug)
            );
        }
        KickTargetSpec::ExactPubkey { pubkey } => {
            if pubkey == prepared.owner_device_pubkey {
                bail!(
                    "cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys"
                );
            }
            let Some(cand) = prepared
                .active_devices
                .iter()
                .find(|c| c.device_pubkey == pubkey)
                .cloned()
            else {
                bail!(
                    "device {} is not an active device in pen '{}'",
                    pubkey.to_hex(),
                    sanitize_cli_display(&prepared.pen_slug)
                );
            };
            (vec![cand], None)
        }
        KickTargetSpec::WholeMember { raw_handle } => {
            let Some(ref resolved_owner_handle) = prepared.owner_handle else {
                bail!(
                    "refusing whole-member kick: unable to verify the owner's own handle from the pen directory; revoke devices individually via 'hogman kick @<handle>/<device>' or 'hogman kick <64-hex>'"
                );
            };
            let stripped = strip_optional_leading_at(&raw_handle);
            let norm_handle = match normalize_member_handle(stripped) {
                Ok(h) => h,
                Err(_) => return Err(format_missing_handle_error(prepared, stripped)),
            };
            if resolved_owner_handle == &norm_handle {
                let sh = sanitize_cli_display(&norm_handle);
                bail!(
                    "refusing to kick the owner's own handle '@{sh}'; revoke individual secondary owner devices explicitly via 'hogman kick @{sh}/<device>' or 'hogman kick {sh} --device' (or run 'hogman pen recover' to rotate owner keys)"
                );
            }
            let devices = active_devices_matching_handle(prepared, &norm_handle);
            if devices.is_empty() {
                return Err(format_missing_handle_error(prepared, stripped));
            }
            if devices.len() > MAX_ATOMIC_KICK_DEVICES {
                let sh = sanitize_cli_display(&norm_handle);
                bail!(
                    "member '@{sh}' has {} active devices, exceeding the single-op limit of {MAX_ATOMIC_KICK_DEVICES}; revoke devices in batches via 'hogman kick @{sh}/<device>'",
                    devices.len()
                );
            }
            (devices, Some(norm_handle))
        }
        KickTargetSpec::PickMemberDevice { raw_handle } => {
            let (norm_handle, all_for_handle) =
                resolve_member_handle_devices(prepared, &raw_handle)?;
            let pickable: Vec<ResolvedDeviceCandidate> = all_for_handle
                .into_iter()
                .filter(|c| c.device_pubkey != prepared.owner_device_pubkey)
                .collect();
            if pickable.is_empty() {
                let sh = sanitize_cli_display(&norm_handle);
                bail!(
                    "owner handle '@{sh}' has no secondary devices to kick (cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys)"
                );
            }
            return Ok(KickResolution::NeedsDevicePick {
                handle: norm_handle,
                pickable,
            });
        }
        KickTargetSpec::MemberDevice {
            raw_handle,
            raw_device,
        } => {
            let (_norm_handle, all_for_handle) =
                resolve_member_handle_devices(prepared, &raw_handle)?;
            (narrow_kick_candidates(&all_for_handle, &raw_device)?, None)
        }
    };

    if devices.is_empty() {
        bail!("no revocable active devices matched target");
    }
    if devices
        .iter()
        .any(|c| c.device_pubkey == prepared.owner_device_pubkey)
    {
        bail!("cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys");
    }
    let risk = KickRiskAssessment::assess(
        &devices,
        prepared.owner_handle.as_deref(),
        expected_handle.is_some(),
    );
    Ok(KickResolution::Selected {
        devices,
        expected_handle,
        risk,
    })
}
