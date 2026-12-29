//! Owner-only `hogman server enable|disable <handle> [device]` operations (`#4664`, `#4665` §3,
//! `#4669`, `#4673`, `#4675`).
//!
//! Security contract:
//! - `server enable`: appends `LogOp::SetDeviceHost { is_host: true }` AND chains a 90-day
//!   `IssueCertGrant` (recording an `AutoRenewGrantRecord` unless `no_auto_renew` is set).
//! - `server disable`: appends `LogOp::SetDeviceHost { is_host: false }`, which atomically
//!   invalidates ALL `CertGrant`s for that device in Layer-0 state, and clears all matching
//!   local `auto_renew_grants`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    Ed25519PublicKey, GrantId, GroupId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, SetDeviceHostOp,
    SigAlg, UnsignedLogEntry, format_device_name_for_render, normalize_and_validate_device_name,
    normalize_member_handle, sanitize_device_name_for_render, sign_acme_root_grant,
};

use crate::registry_client::RegistryClient;
use crate::state::{AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore};

use super::cert_grants::AUTO_SERVER_CERT_GRANT_TTL_DAYS;
use super::directory::load_or_hydrate_directory;
use super::membership::format_device_fingerprint;
use super::sync::sync_authority_state_from_registry;
use super::{load_owner_secret_key, resolve_pen, unix_now_secs};

/// Formats the first 8 uppercase hex characters of a device public key as `XXXX-XXXX` for
/// compact multi-device picker disambiguation (`#4673`, `#4675`).
pub fn format_short_device_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

/// Active pen device candidate for `hogman server enable|disable` disambiguation.
#[derive(Debug, Clone)]
pub struct ServerDeviceCandidate {
    pub device_pubkey: Ed25519PublicKey,
    pub handle: String,
    pub device_name: String,
    pub is_host: bool,
    pub short_fingerprint: String,
    pub fingerprint: String,
}

impl ServerDeviceCandidate {
    pub fn role_label(&self) -> &'static str {
        if self.is_host { "SERVER" } else { "personal" }
    }
}

/// Resolution result for `hogman server enable|disable <handle> [device]`.
#[derive(Debug, Clone)]
pub enum ServerTargetResolution {
    Single(ServerDeviceCandidate),
    Multiple {
        handle: String,
        device_filter: Option<String>,
        candidates: Vec<ServerDeviceCandidate>,
    },
}

/// Result of `hogman server enable`.
#[derive(Debug, Clone, Serialize)]
pub struct ServerEnableOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    pub device_pubkey: Ed25519PublicKey,
    pub handle: String,
    pub device_name: String,
    pub short_fingerprint: String,
    pub set_host_seq: u64,
    pub cert_grant_id: GrantId,
    pub cert_grant_seq: u64,
    pub cert_grant_expires_at_unix: i64,
    pub auto_renew_enabled: bool,
    pub pen_members_can_host: bool,
    pub registry_synced: bool,
}

/// Result of `hogman server disable`.
#[derive(Debug, Clone, Serialize)]
pub struct ServerDisableOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub device_pubkey: Ed25519PublicKey,
    pub handle: String,
    pub device_name: String,
    pub short_fingerprint: String,
    pub set_host_seq: u64,
    pub revoked_grants: Vec<GrantId>,
    pub registry_synced: bool,
}

pub(crate) fn device_name_matches_query(stored_name: &str, query: &str) -> bool {
    if stored_name.eq_ignore_ascii_case(query) {
        return true;
    }
    let sanitized = sanitize_device_name_for_render(stored_name);
    if sanitized.eq_ignore_ascii_case(query) {
        return true;
    }
    if let Ok(norm_q) = normalize_and_validate_device_name(query)
        && let Ok(norm_s) = normalize_and_validate_device_name(stored_name)
        && norm_q == norm_s
    {
        return true;
    }
    false
}

/// Resolves active pen devices matching `<handle> [device]` (or exact 64-hex pubkey) against
/// live verified Layer-0 state and `DirectorySnapshot` for `hogman server enable|disable`.
pub async fn prepare_server_target_candidates(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    handle_or_pk: &str,
    device_opt: Option<&str>,
    allow_insecure_http: bool,
) -> anyhow::Result<ServerTargetResolution> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (state, _) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "this is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let dir = &hydrated.snapshot;

    let trimmed = handle_or_pk.trim();
    if trimmed.is_empty() {
        bail!("member handle (or 64-hex device pubkey) must not be empty");
    }

    // Exact 64-hex Ed25519 device pubkey shortcut.
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pk = Ed25519PublicKey::from_hex(trimmed)?;
        let Some(dev_rec) = state.active_devices().get(&pk) else {
            bail!(
                "device {} is not an active device in pen '{}'",
                pk.to_hex(),
                rec.pen_slug
            );
        };
        let profile = dir.members.get(&pk);
        let handle = profile
            .map(|p| sanitize_device_name_for_render(&p.handle))
            .unwrap_or_else(|| "<unknown>".to_owned());
        let device_name = profile
            .map(|p| format_device_name_for_render(&p.device_name, &pk))
            .unwrap_or_else(|| format_short_device_fingerprint(&pk));
        if let Some(raw_dev) = device_opt {
            let dq = raw_dev.trim();
            let pk_match =
                dq.len() == 64 && Ed25519PublicKey::from_hex(dq).ok().is_some_and(|p| p == pk);
            let name_match = profile
                .map(|p| device_name_matches_query(&p.device_name, dq))
                .unwrap_or(false);
            if !pk_match && !name_match {
                bail!(
                    "device selector '{}' does not match device {} ('{}')",
                    dq,
                    pk.to_hex(),
                    device_name
                );
            }
        }
        return Ok(ServerTargetResolution::Single(ServerDeviceCandidate {
            device_pubkey: pk,
            handle,
            device_name,
            is_host: dev_rec.is_host && state.is_host_active(&pk),
            short_fingerprint: format_short_device_fingerprint(&pk),
            fingerprint: format_device_fingerprint(&pk),
        }));
    }

    let norm_handle = normalize_member_handle(trimmed)?;
    let mut candidates = Vec::new();
    for (pk, profile) in &dir.members {
        let Some(dev_rec) = state.active_devices().get(pk) else {
            continue;
        };
        if normalize_member_handle(&profile.handle).ok().as_deref() != Some(norm_handle.as_str()) {
            continue;
        }
        candidates.push(ServerDeviceCandidate {
            device_pubkey: *pk,
            handle: norm_handle.clone(),
            device_name: format_device_name_for_render(&profile.device_name, pk),
            is_host: dev_rec.is_host && state.is_host_active(pk),
            short_fingerprint: format_short_device_fingerprint(pk),
            fingerprint: format_device_fingerprint(pk),
        });
    }
    if candidates.is_empty() {
        bail!(
            "no active devices found for member '{norm_handle}' in pen '{}'",
            rec.pen_slug
        );
    }
    candidates.sort_by(|a, b| {
        a.device_name
            .to_ascii_lowercase()
            .cmp(&b.device_name.to_ascii_lowercase())
            .then_with(|| a.device_pubkey.cmp(&b.device_pubkey))
    });

    if let Some(raw_dev) = device_opt {
        let dq = raw_dev.trim();
        if dq.is_empty() {
            bail!("device selector must not be empty");
        }
        let exact_pk = if dq.len() == 64 && dq.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(Ed25519PublicKey::from_hex(dq)?)
        } else {
            None
        };
        let mut matched: Vec<ServerDeviceCandidate> = candidates
            .iter()
            .filter(|c| {
                if let Some(pk) = exact_pk {
                    return c.device_pubkey == pk;
                }
                let raw_stored = dir
                    .members
                    .get(&c.device_pubkey)
                    .map(|p| p.device_name.as_str())
                    .unwrap_or(&c.device_name);
                device_name_matches_query(raw_stored, dq)
            })
            .cloned()
            .collect();
        match matched.len() {
            0 => {
                let listing: Vec<String> = candidates
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}) [{}]",
                            c.device_name,
                            c.short_fingerprint,
                            c.role_label()
                        )
                    })
                    .collect();
                bail!(
                    "no active device named '{}' found for member '{norm_handle}' in pen '{}' (available: {})",
                    sanitize_device_name_for_render(dq),
                    rec.pen_slug,
                    listing.join(", ")
                );
            }
            1 => Ok(ServerTargetResolution::Single(matched.remove(0))),
            _ => Ok(ServerTargetResolution::Multiple {
                handle: norm_handle,
                device_filter: Some(sanitize_device_name_for_render(dq)),
                candidates: matched,
            }),
        }
    } else if candidates.len() == 1 {
        Ok(ServerTargetResolution::Single(candidates.remove(0)))
    } else {
        Ok(ServerTargetResolution::Multiple {
            handle: norm_handle,
            device_filter: None,
            candidates,
        })
    }
}

/// Owner-only: enables hosting (`is_host = true`) on `target_pubkey` via `SetDeviceHost` and
/// appends a 90-day ACME `IssueCertGrant`.
pub async fn server_enable(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    target_pubkey: Ed25519PublicKey,
    no_auto_renew: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<ServerEnableOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (mut state, _) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "this is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let Some(dev_rec) = state.active_devices().get(&target_pubkey) else {
        bail!(
            "device {} is not an active device in pen '{}'",
            target_pubkey.to_hex(),
            rec.pen_slug
        );
    };
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let profile = hydrated.snapshot.members.get(&target_pubkey);
    let handle = profile
        .map(|p| sanitize_device_name_for_render(&p.handle))
        .unwrap_or_else(|| "<unknown>".to_owned());
    let device_name = profile
        .map(|p| format_device_name_for_render(&p.device_name, &target_pubkey))
        .unwrap_or_else(|| format_short_device_fingerprint(&target_pubkey));
    let short_fingerprint = format_short_device_fingerprint(&target_pubkey);

    let now_unix = unix_now_secs();
    let already_is_host = dev_rec.is_host;
    let has_valid_root_grant = state
        .effective_active_grants()
        .any(|(_, g)| g.host_pubkey == target_pubkey && g.expires_at_unix > now_unix);
    if already_is_host && has_valid_root_grant {
        bail!(
            "device '{device_name}' ({short_fingerprint}) for '{handle}' is already enabled as a server in pen '{}'",
            rec.pen_slug
        );
    }

    // Step 1: Append SetDeviceHost { is_host: true } unless already set (S7: clean retry when
    // SetDeviceHost(true) succeeded previously but IssueCertGrant failed before commit).
    let set_host_seq = if already_is_host {
        state.head_seq()
    } else {
        let set_host_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: target_pubkey,
                is_host: true,
            }),
        }
        .sign(&sk_owner)?;
        state.apply_entry(set_host_entry.clone(), None)?;
        store.persist_pending_op_if_pen_active(&set_host_entry)?;
        client
            .append_entry(&sk_owner, &rec.group_id, &set_host_entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, set_host_entry.body.seq)?;
        set_host_entry.body.seq
    };

    // Step 2: Append 90-day Root-Pen ACME IssueCertGrant.
    let grant_id = GrantId::generate()?;
    let expires_at_unix = now_unix
        .checked_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400))
        .ok_or_else(|| anyhow::anyhow!("host certificate grant expiry timestamp overflow"))?;
    let ns1_grant_sig = sign_acme_root_grant(
        &sk_owner,
        &rec.group_id,
        state.owner_epoch(),
        &grant_id,
        &target_pubkey,
        expires_at_unix,
    );
    let grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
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
            host_pubkey: target_pubkey,
            expires_at_unix,
            ns1_grant_sig,
        }),
    }
    .sign(&sk_owner)?;
    state.apply_entry(grant_entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&grant_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &grant_entry, None, &[])
        .await?;
    store.clear_pending_op(&rec.group_id, grant_entry.body.seq)?;
    let cert_grant_seq = grant_entry.body.seq;

    let auto_renew_record = if no_auto_renew {
        None
    } else {
        Some(AutoRenewGrantRecord {
            grant_id,
            host_pubkey: target_pubkey,
            scope: AutoRenewScope::RootPen,
            ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
            last_renewed_at_unix: now_unix,
            expires_at_unix,
        })
    };
    let auto_renew_enabled = auto_renew_record.is_some();

    let pen_members_can_host = hydrated.snapshot.members_can_host;
    let hydrated_dir = hydrated.snapshot;
    let hydrated_dir_seq = hydrated.dir_seq;
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.is_host = state.is_host_active(&updated_rec.device_pubkey);
            if (updated_rec.owner_epoch, updated_rec.gmk_epoch)
                == (state.owner_epoch(), state.gmk_epoch())
                && hydrated_dir_seq >= updated_rec.directory_seq
            {
                updated_rec.directory = Some(hydrated_dir);
                updated_rec.directory_seq = hydrated_dir_seq;
            }
            if let Some(ar) = auto_renew_record {
                updated_rec.record_auto_renew_grant(ar);
            }
            Ok(())
        },
        |_, _| Ok(()),
    )?;

    Ok(ServerEnableOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        device_pubkey: target_pubkey,
        handle,
        device_name,
        short_fingerprint,
        set_host_seq,
        cert_grant_id: grant_id,
        cert_grant_seq,
        cert_grant_expires_at_unix: expires_at_unix,
        auto_renew_enabled,
        pen_members_can_host,
        registry_synced: true,
    })
}

/// Owner-only: disables hosting (`is_host = false`) on `target_pubkey` via `SetDeviceHost`,
/// atomically invalidating ALL `CertGrant`s in Layer-0 state and clearing matching local
/// `auto_renew_grants`.
pub async fn server_disable(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    target_pubkey: Ed25519PublicKey,
    allow_insecure_http: bool,
) -> anyhow::Result<ServerDisableOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (mut state, _) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "this is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let Some(dev_rec) = state.active_devices().get(&target_pubkey) else {
        bail!(
            "device {} is not an active device in pen '{}'",
            target_pubkey.to_hex(),
            rec.pen_slug
        );
    };
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let profile = hydrated.snapshot.members.get(&target_pubkey);
    let handle = profile
        .map(|p| sanitize_device_name_for_render(&p.handle))
        .unwrap_or_else(|| "<unknown>".to_owned());
    let device_name = profile
        .map(|p| format_device_name_for_render(&p.device_name, &target_pubkey))
        .unwrap_or_else(|| format_short_device_fingerprint(&target_pubkey));
    let short_fingerprint = format_short_device_fingerprint(&target_pubkey);

    if !dev_rec.is_host {
        bail!(
            "device '{device_name}' ({short_fingerprint}) for '{handle}' is not enabled as a server in pen '{}'",
            rec.pen_slug
        );
    }

    let mut revoked_grants: Vec<GrantId> = state
        .effective_active_grants()
        .filter(|(_, g)| g.host_pubkey == target_pubkey)
        .map(|(gid, _)| *gid)
        .collect();
    revoked_grants.sort();

    let set_host_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: target_pubkey,
            is_host: false,
        }),
    }
    .sign(&sk_owner)?;
    state.apply_entry(set_host_entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&set_host_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &set_host_entry, None, &[])
        .await?;
    store.clear_pending_op(&rec.group_id, set_host_entry.body.seq)?;
    let set_host_seq = set_host_entry.body.seq;

    let hydrated_dir = hydrated.snapshot;
    let hydrated_dir_seq = hydrated.dir_seq;
    let state_dir_for_streams = store.root_dir().to_path_buf();
    let disable_local_device = target_pubkey == rec.device_pubkey;
    let group_id_for_streams = rec.group_id;
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.is_host = state.is_host_active(&updated_rec.device_pubkey);
            if (updated_rec.owner_epoch, updated_rec.gmk_epoch)
                == (state.owner_epoch(), state.gmk_epoch())
                && hydrated_dir_seq >= updated_rec.directory_seq
            {
                updated_rec.directory = Some(hydrated_dir);
                updated_rec.directory_seq = hydrated_dir_seq;
            }
            updated_rec.remove_auto_renew_for_host(&target_pubkey);
            updated_rec.reconcile_share_pins_with_state(&state);
            Ok(())
        },
        |_, _| {
            // `RT-7`: when disabling hosting on THIS local device, remove local `streams.json`
            // cleanly (symlink-safe regular file unlink) so re-enabling hosting later cannot
            // silently revive forgotten persistent `ALPN_STREAM` listeners.
            if disable_local_device {
                let streams_path =
                    super::default_streams_file_path(&state_dir_for_streams, &group_id_for_streams);
                match std::fs::symlink_metadata(&streams_path) {
                    Ok(meta) if meta.file_type().is_file() => {
                        if let Err(err) = std::fs::remove_file(&streams_path)
                            && err.kind() != std::io::ErrorKind::NotFound
                        {
                            tracing::warn!(
                                path = %streams_path.display(),
                                %err,
                                "failed removing local streams.json during server disable"
                            );
                        }
                    }
                    Ok(_) => {
                        tracing::warn!(
                            path = %streams_path.display(),
                            "refusing to remove non-regular/symlink streams.json during server disable"
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        tracing::warn!(
                            path = %streams_path.display(),
                            %err,
                            "failed inspecting local streams.json during server disable"
                        );
                    }
                }
            }
            Ok(())
        },
    )?;

    Ok(ServerDisableOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        device_pubkey: target_pubkey,
        handle,
        device_name,
        short_fingerprint,
        set_host_seq,
        revoked_grants,
        registry_synced: true,
    })
}
