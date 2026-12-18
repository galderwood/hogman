//! High-level Sub-Pen membership operations (`subpen_add_target` & `subpen_remove_target`)
//! enforcing strict isolation between personal member handles and explicit `--server` hosts
//! (`#4424`, `#4430`, `#4433`, `#4434`, `#4664`, `#4665` §4).
//!
//! Security contract (`#4665` §4 `[MUST]`):
//! - `SubpenTargetSelector::MemberHandle(handle)` selects ONLY personal (`!is_host`) active
//!   devices of `handle` — NEVER adds server devices and NEVER issues any Sub-Pen `CertGrant`.
//! - `SubpenTargetSelector::ServerDevice(device)` explicitly selects ONE active `is_host` server
//!   device (failing closed on non-host devices or ambiguous names across members), adds it to
//!   `subpen_members`, and issues a scoped 90-day `CertGrantScope::SubPen` cert grant.
//! - `subpen_remove_target` appends explicit `LogOp::RevokeGrant` entries for every matching
//!   raw Sub-Pen `CertGrant` (permanently revoking them in Layer-0 state so re-adding the server
//!   can never reactivate an old grant), appends `LogOp::SubPenRemoveMember` to remove Sub-Pen
//!   membership, and clears matching local `auto_renew_grants`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, CertGrantScope, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, GrantId,
    GroupId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RevokeGrantOp, SigAlg, SubPenAddMemberOp,
    SubPenId, SubPenRemoveMemberOp, UnsignedLogEntry, derive_pen_transport_key,
    format_device_name_for_render, normalize_and_validate_device_name, normalize_member_handle,
    sanitize_device_name_for_render, sign_acme_subpen_grant,
};

use crate::state::{AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore};

use super::approve::AUTO_SERVER_CERT_GRANT_TTL_DAYS;
use super::directory::load_or_hydrate_directory;
use super::membership::format_device_fingerprint;
use super::resolve::{PenTarget, ResolvedDeviceCandidate, resolve_verified_subpen};
use super::server::format_short_device_fingerprint;
use super::sync::sync_owner_log_or_local;
use super::{load_or_init_master_seed, load_owner_secret_key, resolve_pen, unix_now_secs};

/// Target selector for `hogman subpen add` / `remove` (`#4664`, `#4665` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubpenTargetSelector<'a> {
    /// Positional `<handle>`: selects ONLY personal (`!is_host`) active devices of `<handle>`.
    MemberHandle(&'a str),
    /// Explicit `--server <device-name|64-hex>`: selects ONE active `is_host` server device.
    ServerDevice(&'a str),
}

impl SubpenTargetSelector<'_> {
    /// Human-readable label for prompts and diagnostics.
    pub fn display_label(&self) -> String {
        match self {
            Self::MemberHandle(h) => sanitize_device_name_for_render(h),
            Self::ServerDevice(s) => format!("server {}", sanitize_device_name_for_render(s)),
        }
    }
}

/// Outcome of adding a member handle or `--server` device to a Sub-Pen via [`subpen_add_target`].
#[derive(Debug, Clone, Serialize)]
pub struct SubpenAddOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: SubPenId,
    pub subpen_slug: String,
    pub target_devices: Vec<Ed25519PublicKey>,
    pub added_devices: Vec<Ed25519PublicKey>,
    pub issued_grants: Vec<GrantId>,
    pub auto_renew_enabled: bool,
    pub head_seq: u64,
    pub registry_synced: bool,
}

/// Outcome of removing a member handle or `--server` device from a Sub-Pen via
/// [`subpen_remove_target`].
#[derive(Debug, Clone, Serialize)]
pub struct SubpenRemoveOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: SubPenId,
    pub subpen_slug: String,
    pub target_devices: Vec<Ed25519PublicKey>,
    pub removed_devices: Vec<Ed25519PublicKey>,
    pub revoked_grants: Vec<GrantId>,
    pub head_seq: u64,
    pub registry_synced: bool,
}

/// Loads `sk_owner` if present in local keychain, otherwise derives this device's transport key
/// (`sk_transport`) so an authorized `SubPenAdmin` can execute Sub-Pen operations without
/// possessing `sk_owner`.
pub(super) fn load_owner_or_device_signer(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    expected_device_pubkey: Ed25519PublicKey,
) -> anyhow::Result<(Ed25519SecretKey, bool)> {
    if let Ok(sk_owner) = load_owner_secret_key(keychain, group_id) {
        return Ok((sk_owner, true));
    }
    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &group_id);
    if sk_transport.public_key() != expected_device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            expected_device_pubkey.to_hex()
        );
    }
    Ok((sk_transport, false))
}

/// Verifies `signer_pk` is either `state.pk_owner()` OR an active `SubPenAdmin` for `subpen_id`.
/// Fails closed if the local key is neither (including a `SubPenAdmin` of a DIFFERENT Sub-Pen!).
pub(super) fn verify_subpen_authority(
    state: &AuthorityState,
    signer_pk: &Ed25519PublicKey,
    subpen_id: &SubPenId,
    subpen_slug: &str,
) -> anyhow::Result<()> {
    if *signer_pk == state.pk_owner() || state.is_subpen_admin_active(signer_pk, subpen_id) {
        return Ok(());
    }
    bail!(
        "local key {} is neither pen owner nor active SubPenAdmin for Sub-Pen '{subpen_slug}'",
        signer_pk.to_hex()
    );
}

/// Preview of devices affected by `hogman subpen add` / `remove` for operator confirmation
/// prompts (`#4424`, `#4433` #5, `#4665` §4).
#[derive(Debug, Clone)]
pub struct PreparedSubpenHandleTarget {
    pub pen_slug: String,
    pub pen_apex: String,
    pub subpen_slug: String,
    pub devices: Vec<ResolvedDeviceCandidate>,
    pub cert_scope_pattern: String,
}

fn device_name_matches(stored: &str, query: &str) -> bool {
    if stored.eq_ignore_ascii_case(query) {
        return true;
    }
    if sanitize_device_name_for_render(stored).eq_ignore_ascii_case(query) {
        return true;
    }
    if let Ok(norm_q) = normalize_and_validate_device_name(query)
        && let Ok(norm_s) = normalize_and_validate_device_name(stored)
        && norm_q == norm_s
    {
        return true;
    }
    false
}

fn build_candidate(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    pk: Ed25519PublicKey,
) -> Option<ResolvedDeviceCandidate> {
    let dev_rec = state.active_devices().get(&pk)?;
    let profile = dir.members.get(&pk);
    Some(ResolvedDeviceCandidate {
        device_pubkey: pk,
        handle: profile.map(|p| sanitize_device_name_for_render(&p.handle)),
        device_name: profile.map(|p| format_device_name_for_render(&p.device_name, &pk)),
        is_host: dev_rec.is_host && state.is_host_active(&pk),
        fingerprint: format_device_fingerprint(&pk),
    })
}

fn resolve_subpen_selector_devices(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    pen_slug: &str,
    subpen_id: SubPenId,
    subpen_slug: &str,
    selector: SubpenTargetSelector<'_>,
    is_add: bool,
) -> anyhow::Result<Vec<ResolvedDeviceCandidate>> {
    match selector {
        SubpenTargetSelector::MemberHandle(raw_handle) => {
            let norm_handle = normalize_member_handle(raw_handle)?;
            let mut personal = Vec::new();
            let mut servers = Vec::new();
            for (pk, profile) in &dir.members {
                let Some(cand) = build_candidate(state, dir, *pk) else {
                    continue;
                };
                if normalize_member_handle(&profile.handle).ok().as_deref()
                    != Some(norm_handle.as_str())
                {
                    continue;
                }
                if cand.is_host {
                    servers.push(cand);
                } else {
                    personal.push(cand);
                }
            }
            personal.sort_by(|a, b| {
                a.device_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(&b.device_name.as_deref().unwrap_or("").to_ascii_lowercase())
                    .then_with(|| a.device_pubkey.cmp(&b.device_pubkey))
            });
            servers.sort_by(|a, b| {
                a.device_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(&b.device_name.as_deref().unwrap_or("").to_ascii_lowercase())
                    .then_with(|| a.device_pubkey.cmp(&b.device_pubkey))
            });

            if !is_add {
                // S2: `subpen remove <pen/subpen> <handle>` removes ALL of `<handle>`'s active
                // devices currently in `subpen_members[subpen_id]` (or holding Sub-Pen grants for
                // `subpen_id`) — BOTH personal devices AND server devices!
                if personal.is_empty() && servers.is_empty() {
                    bail!("no active devices found for member '{norm_handle}' in pen '{pen_slug}'");
                }
                let members_set = state.subpen_members().get(&subpen_id);
                let mut removable: Vec<ResolvedDeviceCandidate> = personal
                    .into_iter()
                    .chain(servers)
                    .filter(|cand| {
                        let in_subpen = members_set
                            .is_some_and(|set| set.contains(&cand.device_pubkey));
                        let has_grant = state.active_grants().values().any(|g| {
                            g.host_pubkey == cand.device_pubkey
                                && matches!(
                                    g.scope,
                                    CertGrantScope::SubPen { subpen_id: g_sp, .. } if g_sp == subpen_id
                                )
                        });
                        in_subpen || has_grant
                    })
                    .collect();
                removable.sort_by(|a, b| {
                    a.device_name
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .cmp(&b.device_name.as_deref().unwrap_or("").to_ascii_lowercase())
                        .then_with(|| a.device_pubkey.cmp(&b.device_pubkey))
                });
                if removable.is_empty() {
                    bail!(
                        "no matching devices for '{}' are currently members of or hold active grants in Sub-Pen '{subpen_slug}'",
                        selector.display_label()
                    );
                }
                return Ok(removable);
            }

            // `#4665` §4: `subpen add <pen/subpen> <handle>` selects personal (`!is_host`) devices ONLY.
            if personal.is_empty() {
                if !servers.is_empty() {
                    let server_list: Vec<String> = servers
                        .iter()
                        .map(|s| {
                            format!(
                                "{} ({})",
                                s.device_name.as_deref().unwrap_or("server"),
                                format_short_device_fingerprint(&s.device_pubkey),
                            )
                        })
                        .collect();
                    bail!(
                        "member '{norm_handle}' only has server device(s) ({}); pass `--server <device>` to add a server for Sub-Pen '{subpen_slug}'",
                        server_list.join(", ")
                    );
                }
                bail!("no active devices found for member '{norm_handle}' in pen '{pen_slug}'");
            }
            Ok(personal)
        }
        SubpenTargetSelector::ServerDevice(raw_server) => {
            let trimmed = raw_server.trim();
            if trimmed.is_empty() {
                bail!("--server device selector must not be empty");
            }

            let cand = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                let pk = Ed25519PublicKey::from_hex(trimmed)?;
                build_candidate(state, dir, pk).ok_or_else(|| {
                    anyhow::anyhow!(
                        "device {} is not an active device in pen '{pen_slug}'",
                        pk.to_hex()
                    )
                })?
            } else {
                let mut matches: Vec<ResolvedDeviceCandidate> = Vec::new();
                for (pk, profile) in &dir.members {
                    if !device_name_matches(&profile.device_name, trimmed) {
                        continue;
                    }
                    if let Some(c) = build_candidate(state, dir, *pk) {
                        matches.push(c);
                    }
                }
                matches.sort_by_key(|a| a.device_pubkey);
                match matches.len() {
                    0 => bail!(
                        "no active device named '{}' found in pen '{pen_slug}'",
                        sanitize_device_name_for_render(trimmed)
                    ),
                    1 => matches.remove(0),
                    _ => {
                        let listing: Vec<String> = matches
                            .iter()
                            .map(|c| {
                                format!(
                                    "{}/{} ({}, {}, {})",
                                    c.handle.as_deref().unwrap_or("<unknown>"),
                                    c.device_name.as_deref().unwrap_or("<unknown>"),
                                    format_short_device_fingerprint(&c.device_pubkey),
                                    c.role_label(),
                                    c.device_pubkey.to_hex(),
                                )
                            })
                            .collect();
                        bail!(
                            "device name '{}' is ambiguous across multiple active devices in pen '{pen_slug}' ({}); pass the exact 64-hex device pubkey via `--server <64-hex>`",
                            sanitize_device_name_for_render(trimmed),
                            listing.join("; "),
                        );
                    }
                }
            };

            if is_add {
                if !cand.is_host {
                    let h = cand.handle.as_deref().unwrap_or("<handle>");
                    let dn = cand.device_name.as_deref().unwrap_or(trimmed);
                    bail!(
                        "device '{}' is not enabled as a server; run 'hogman server enable {} {}' first",
                        sanitize_device_name_for_render(dn),
                        sanitize_device_name_for_render(h),
                        sanitize_device_name_for_render(dn),
                    );
                }
            } else {
                let is_member = state
                    .subpen_members()
                    .get(&subpen_id)
                    .is_some_and(|set| set.contains(&cand.device_pubkey));
                let has_subpen_grant = state.active_grants().values().any(|g| {
                    g.host_pubkey == cand.device_pubkey
                        && matches!(
                            g.scope,
                            CertGrantScope::SubPen { subpen_id: g_sp, .. } if g_sp == subpen_id
                        )
                });
                if !cand.is_host && !is_member && !has_subpen_grant {
                    let dn = cand.device_name.as_deref().unwrap_or(trimmed);
                    bail!(
                        "device '{}' is not a server or member of Sub-Pen '{subpen_slug}'",
                        sanitize_device_name_for_render(dn)
                    );
                }
            }

            Ok(vec![cand])
        }
    }
}

/// Resolves a member handle or `--server` selector against Layer-0 verified state + directory
/// for `hogman subpen add` / `remove` interactive confirmation prompts (`#4433` #5, `#4665` §4).
pub async fn prepare_subpen_targets(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    selector: SubpenTargetSelector<'_>,
    is_add: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedSubpenHandleTarget> {
    let subpen_slug = pen_target.subpen_slug.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Sub-Pen target must include '/<subpen>' (got '{}')",
            pen_target.display_target()
        )
    })?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk).await?;
    let (subpen_id, _, _) = resolve_verified_subpen(&state, &hydrated.snapshot, subpen_slug)?;
    verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, subpen_slug)?;
    let devices = resolve_subpen_selector_devices(
        &state,
        &hydrated.snapshot,
        &rec.pen_slug,
        subpen_id,
        subpen_slug,
        selector,
        is_add,
    )?;
    let cert_scope_pattern = format!("*--{subpen_slug}--{}.{}", rec.pen_slug, rec.pen_apex);
    Ok(PreparedSubpenHandleTarget {
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        subpen_slug: subpen_slug.to_owned(),
        devices,
        cert_scope_pattern,
    })
}

/// Adds a member's personal devices (`SubpenTargetSelector::MemberHandle`) OR a specific active
/// server device (`SubpenTargetSelector::ServerDevice`) to `<pen>/<subpen>`.
///
/// - `MemberHandle`: adds ONLY personal (`!is_host`) active devices to `subpen_members`; NEVER
///   adds servers and NEVER issues any Sub-Pen `CertGrant` (`#4665` §4 `[MUST]`).
/// - `ServerDevice`: adds the specific active `is_host` server device to `subpen_members` AND
///   issues a scoped 90-day `CertGrantScope::SubPen` cert grant (recording a local `0600`
///   [`AutoRenewGrantRecord`] unless `no_auto_renew == true`).
#[allow(clippy::too_many_arguments)]
pub async fn subpen_add_target(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    selector: SubpenTargetSelector<'_>,
    no_auto_renew: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubpenAddOutcome> {
    let subpen_slug = pen_target.subpen_slug.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Sub-Pen target must include '/<subpen>' (got '{}')",
            pen_target.display_target()
        )
    })?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk).await?;
    let (subpen_id, scope_salt, dns_scope_commit) =
        resolve_verified_subpen(&state, &hydrated.snapshot, subpen_slug)?;
    verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, subpen_slug)?;

    let devices = resolve_subpen_selector_devices(
        &state,
        &hydrated.snapshot,
        &rec.pen_slug,
        subpen_id,
        subpen_slug,
        selector,
        true,
    )?;

    let mut target_devices = Vec::with_capacity(devices.len());
    let mut added_devices = Vec::new();
    let mut issued_grants = Vec::new();
    let mut new_auto_renews = Vec::new();
    let mut registry_synced = false;

    let is_explicit_server_mode = matches!(selector, SubpenTargetSelector::ServerDevice(_));

    for cand in devices {
        target_devices.push(cand.device_pubkey);
        let already_member = state
            .subpen_members()
            .get(&subpen_id)
            .is_some_and(|set| set.contains(&cand.device_pubkey));

        // Low 3: Before adding a server/host to a Sub-Pen, revoke any stray raw `(host, subpen)`
        // grants in `state.active_grants()` (e.g. left behind by v0.2.1 `IssueCertGrant` without
        // `SubPenAddMember` or an older `subpen remove`) so re-adding never revives a stale grant.
        if is_explicit_server_mode && cand.is_host && !already_member {
            let mut stray_subpen_grants: Vec<GrantId> = state
                .active_grants()
                .iter()
                .filter(|(_, g)| {
                    g.host_pubkey == cand.device_pubkey
                        && matches!(
                            g.scope,
                            CertGrantScope::SubPen { subpen_id: g_sp, .. } if g_sp == subpen_id
                        )
                })
                .map(|(gid, _)| *gid)
                .collect();
            stray_subpen_grants.sort();

            for grant_id in stray_subpen_grants {
                let revoke_entry = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id: rec.group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: state.owner_epoch(),
                    recovery_epoch: state.recovery_epoch(),
                    author: signer_sk.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: None,
                    op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
                }
                .sign(&signer_sk)?;
                let mut next_state = state.clone();
                next_state.apply_entry(revoke_entry.clone(), None)?;
                store.persist_pending_op(&revoke_entry)?;
                if let Some(ref client) = client_opt {
                    if let Err(err) = client
                        .append_entry(&signer_sk, &rec.group_id, &revoke_entry, None, &[])
                        .await
                    {
                        let _ = store.clear_pending_op(&rec.group_id, revoke_entry.body.seq);
                        return Err(err.into());
                    }
                    store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;
                    registry_synced = true;
                }
                state = next_state;
            }
        }

        if !already_member {
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::SubPenAddMember(SubPenAddMemberOp {
                    subpen_id,
                    device_pubkey: cand.device_pubkey,
                }),
            }
            .sign(&signer_sk)?;
            state.apply_entry(entry.clone(), None)?;
            store.persist_pending_op(&entry)?;
            if let Some(ref client) = client_opt {
                client
                    .append_entry(&signer_sk, &rec.group_id, &entry, None, &[])
                    .await?;
                store.clear_pending_op(&rec.group_id, entry.body.seq)?;
                registry_synced = true;
            }
            added_devices.push(cand.device_pubkey);
        }

        // #4665 §4 [MUST]: ONLY explicit `--server` additions may issue a Sub-Pen CertGrant!
        if is_explicit_server_mode && cand.is_host {
            let grant_id = GrantId::generate()?;
            let now_unix = unix_now_secs();
            let expires_at_unix = now_unix
                .checked_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400))
                .ok_or_else(|| anyhow::anyhow!("Sub-Pen CertGrant expiry overflow"))?;
            let ns1_grant_sig = sign_acme_subpen_grant(
                &signer_sk,
                &rec.group_id,
                state.owner_epoch(),
                &grant_id,
                &cand.device_pubkey,
                &dns_scope_commit,
                expires_at_unix,
            );
            let grant_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: cand.device_pubkey,
                    scope: CertGrantScope::SubPen {
                        subpen_id,
                        dns_scope_commit,
                    },
                    expires_at_unix,
                    ns1_grant_sig,
                }),
            }
            .sign(&signer_sk)?;
            state.apply_entry(grant_entry.clone(), None)?;
            store.persist_pending_op(&grant_entry)?;
            if let Some(ref client) = client_opt {
                client
                    .append_entry(&signer_sk, &rec.group_id, &grant_entry, None, &[])
                    .await?;
                store.clear_pending_op(&rec.group_id, grant_entry.body.seq)?;
                registry_synced = true;
            }
            issued_grants.push(grant_id);
            if !no_auto_renew {
                new_auto_renews.push(AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: cand.device_pubkey,
                    scope: AutoRenewScope::SubPen {
                        subpen_id,
                        subpen_slug: subpen_slug.to_owned(),
                        scope_salt,
                    },
                    ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                });
            }
        }
    }

    let auto_renew_enabled = !new_auto_renews.is_empty();
    let hydrated_dir = hydrated.snapshot;
    let hydrated_dir_seq = hydrated.dir_seq;
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.record_verified_authority_head(&state);
        updated_rec.owner_epoch = state.owner_epoch();
        if (updated_rec.owner_epoch, updated_rec.gmk_epoch)
            == (state.owner_epoch(), state.gmk_epoch())
            && hydrated_dir_seq >= updated_rec.directory_seq
        {
            updated_rec.directory = Some(hydrated_dir);
            updated_rec.directory_seq = hydrated_dir_seq;
        }
        for ar in new_auto_renews {
            updated_rec.record_auto_renew_grant(ar);
        }
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    Ok(SubpenAddOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_id,
        subpen_slug: subpen_slug.to_owned(),
        target_devices,
        added_devices,
        issued_grants,
        auto_renew_enabled,
        head_seq: state.head_seq(),
        registry_synced,
    })
}

/// Removes a member's devices (`SubpenTargetSelector::MemberHandle`) OR a specific server
/// device (`SubpenTargetSelector::ServerDevice`) from `<pen>/<subpen>`.
///
/// Appends explicit `LogOp::RevokeGrant` entries for every matching raw Sub-Pen `CertGrant`
/// (permanently revoking them in Layer-0 state), appends `LogOp::SubPenRemoveMember` to remove
/// Sub-Pen membership, and clears matching local `auto_renew_grants`.
#[allow(clippy::too_many_arguments)]
pub async fn subpen_remove_target(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    selector: SubpenTargetSelector<'_>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubpenRemoveOutcome> {
    let subpen_slug = pen_target.subpen_slug.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Sub-Pen target must include '/<subpen>' (got '{}')",
            pen_target.display_target()
        )
    })?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk).await?;
    let (subpen_id, _salt, _commit) =
        resolve_verified_subpen(&state, &hydrated.snapshot, subpen_slug)?;
    verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, subpen_slug)?;

    let devices = resolve_subpen_selector_devices(
        &state,
        &hydrated.snapshot,
        &rec.pen_slug,
        subpen_id,
        subpen_slug,
        selector,
        false,
    )?;

    let mut target_devices = Vec::with_capacity(devices.len());
    let mut removed_devices = Vec::new();
    let mut revoked_grants = Vec::new();
    let mut registry_synced = false;

    for cand in devices {
        target_devices.push(cand.device_pubkey);

        let is_member = state
            .subpen_members()
            .get(&subpen_id)
            .is_some_and(|set| set.contains(&cand.device_pubkey));

        let target_is_subpen_admin = state
            .subpen_admins()
            .get(&subpen_id)
            .is_some_and(|set| set.contains(&cand.device_pubkey));
        if is_member && target_is_subpen_admin {
            if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                let _ = persist_subpen_remove_state(
                    store,
                    &rec.group_id,
                    &subpen_id,
                    &state,
                    &removed_devices,
                    &revoked_grants,
                );
            }
            bail!(
                "SubPenRemoveMember cannot remove an active SubPenAdmin (Owner must RevokeSubPenAdmin first)"
            );
        }

        // Scan raw `state.active_grants()` (not only `effective_active_grants()`) so every
        // Sub-Pen `CertGrant` for `(cand.device_pubkey, subpen_id)` is permanently revoked via
        // explicit `LogOp::RevokeGrant` and can NEVER be reactivated if the server is later re-added.
        let mut raw_subpen_grants: Vec<GrantId> = state
            .active_grants()
            .iter()
            .filter(|(_, g)| {
                g.host_pubkey == cand.device_pubkey
                    && matches!(
                        g.scope,
                        CertGrantScope::SubPen { subpen_id: g_sp, .. } if g_sp == subpen_id
                    )
            })
            .map(|(gid, _)| *gid)
            .collect();
        raw_subpen_grants.sort();

        for grant_id in raw_subpen_grants {
            let revoke_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
            }
            .sign(&signer_sk)?;

            let mut next_state = state.clone();
            if let Err(err) = next_state.apply_entry(revoke_entry.clone(), None) {
                if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                    let _ = persist_subpen_remove_state(
                        store,
                        &rec.group_id,
                        &subpen_id,
                        &state,
                        &removed_devices,
                        &revoked_grants,
                    );
                }
                return Err(err.into());
            }
            store.persist_pending_op(&revoke_entry)?;
            if let Some(ref client) = client_opt {
                if let Err(err) = client
                    .append_entry(&signer_sk, &rec.group_id, &revoke_entry, None, &[])
                    .await
                {
                    let _ = store.clear_pending_op(&rec.group_id, revoke_entry.body.seq);
                    if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                        let _ = persist_subpen_remove_state(
                            store,
                            &rec.group_id,
                            &subpen_id,
                            &state,
                            &removed_devices,
                            &revoked_grants,
                        );
                    }
                    return Err(err.into());
                }
                store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;
                registry_synced = true;
            }
            state = next_state;
            revoked_grants.push(grant_id);
        }

        if is_member {
            // Layer-0 `SubPenRemoveMember` removes Sub-Pen membership; all matching Sub-Pen
            // `CertGrant`s were explicitly and permanently revoked via `LogOp::RevokeGrant` above.
            let remove_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
                    subpen_id,
                    device_pubkey: cand.device_pubkey,
                }),
            }
            .sign(&signer_sk)?;

            let mut next_state = state.clone();
            if let Err(err) = next_state.apply_entry(remove_entry.clone(), None) {
                if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                    let _ = persist_subpen_remove_state(
                        store,
                        &rec.group_id,
                        &subpen_id,
                        &state,
                        &removed_devices,
                        &revoked_grants,
                    );
                }
                return Err(err.into());
            }
            store.persist_pending_op(&remove_entry)?;
            if let Some(ref client) = client_opt {
                if let Err(err) = client
                    .append_entry(&signer_sk, &rec.group_id, &remove_entry, None, &[])
                    .await
                {
                    let _ = store.clear_pending_op(&rec.group_id, remove_entry.body.seq);
                    if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                        let _ = persist_subpen_remove_state(
                            store,
                            &rec.group_id,
                            &subpen_id,
                            &state,
                            &removed_devices,
                            &revoked_grants,
                        );
                    }
                    return Err(err.into());
                }
                store.clear_pending_op(&rec.group_id, remove_entry.body.seq)?;
                registry_synced = true;
            }
            state = next_state;
            removed_devices.push(cand.device_pubkey);
        }
    }

    if removed_devices.is_empty() && revoked_grants.is_empty() {
        bail!(
            "no matching devices for '{}' are currently members of or hold active grants in Sub-Pen '{subpen_slug}'",
            selector.display_label()
        );
    }

    persist_subpen_remove_state(
        store,
        &rec.group_id,
        &subpen_id,
        &state,
        &target_devices,
        &revoked_grants,
    )?;

    Ok(SubpenRemoveOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_id,
        subpen_slug: subpen_slug.to_owned(),
        target_devices,
        removed_devices,
        revoked_grants,
        head_seq: state.head_seq(),
        registry_synced,
    })
}

fn persist_subpen_remove_state(
    store: &mut ClientStore,
    group_id: &GroupId,
    subpen_id: &SubPenId,
    state: &AuthorityState,
    devices_to_clear: &[Ed25519PublicKey],
    revoked_grants: &[GrantId],
) -> anyhow::Result<()> {
    store.mutate_pen_atomic(group_id, |updated_rec| {
        updated_rec.record_verified_authority_head(state);
        updated_rec.owner_epoch = state.owner_epoch();
        for dev_pk in devices_to_clear {
            updated_rec.remove_auto_renew_for_host_subpen(dev_pk, subpen_id);
        }
        for gid in revoked_grants {
            updated_rec.remove_auto_renew_for_grant(gid);
        }
        Ok(())
    })?;
    store.save_pen_authority_log(state)?;
    Ok(())
}
