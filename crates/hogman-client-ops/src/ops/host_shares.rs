//! 1-command host share publishing (`hogman share` / `unshare`), writing `0600` local
//! `shares.json`, signing & encrypting [`hogman_dag::SignedHostShares`] under the pen `GMK`,
//! uploading to `hogman-registry`, and signaling local `hogman-hostd` via `SIGHUP`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Serialize;

use hogman_dag::names::{ShareLabel, validate_share_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, GameProtocol, GroupId,
    HOST_SHARES_MAX_BYTES, HOST_SHARES_MAX_ENTRIES, HOST_SHARES_MIN_GAME_PORT, HostShareEntry,
    HostShareKind, HostSharesPayload, SignedHostShares, derive_pen_transport_key,
    encrypt_and_sign_host_shares, format_device_name_for_render, sanitize_device_name_for_render,
    verify_and_decrypt_host_shares,
};

use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, HotKeychainStore, OwnerKeyVaultStore, PenClientRecord, PenLifecycleStatus,
    canonical_share_scope_key, open_owner_vault_readonly,
};

use super::cert_status::default_cert_status_path;
use super::local_shares_io::{
    HostdSignalOutcome, load_local_shares_file_optional, save_local_shares_file,
    signal_hostd_sighup_with_state_dir,
};
use super::resolve::PenTarget;
use super::server::format_short_device_fingerprint;
use super::share_target_validation::{
    LocalShareKind, LocalShareSpec, LocalSharesFile, TargetValidationPolicy, is_denied_game_port,
    validate_folder_target, validate_web_target,
};
use super::sync_reconstruct::sync_authority_state_from_registry;
use super::{
    LocalStreamSpec, LocalStreamsFile, default_streams_file_path, load_or_init_master_seed,
    load_verified_pen_gmk, resolve_pen,
};

pub use hogman_client_core::share_query::default_shares_file_path;

/// Default local `0600` `hostd.pid` path paired with `shares_file`.
pub fn default_hostd_pid_path(shares_file: &Path) -> PathBuf {
    shares_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("hostd.pid")
}

/// Target specification for 1-command `hogman share` publishing (strictly Web or Folder).
#[derive(Debug, Clone)]
pub enum PublishShareTarget {
    Web {
        url: String,
        tls_pin: Option<String>,
    },
    Folder {
        root_dir: PathBuf,
    },
}

/// Request parameters for [`publish_host_share`].
#[derive(Debug, Clone)]
pub struct PublishHostShareRequest {
    pub pen_target: PenTarget,
    pub slug: String,
    pub target: PublishShareTarget,
    pub direct_only: bool,
    pub shares_file_override: Option<PathBuf>,
    pub pid_file_override: Option<PathBuf>,
    pub forbidden_self_ports: Vec<u16>,
    pub offline: bool,
    pub allow_insecure_http: bool,
}

/// Result of 1-command [`publish_host_share`].
#[derive(Debug, Clone, Serialize)]
pub struct PublishHostShareOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub slug: String,
    pub fqdn: String,
    pub url: String,
    pub kind: HostShareKind,
    pub direct_only: bool,
    pub shares_file: PathBuf,
    pub shares_seq: u64,
    pub gmk_epoch: u64,
    pub registry_synced: bool,
    pub hostd_signaled: bool,
    pub hostd_pid: Option<u32>,
    pub hostd_signal_note: Option<String>,
}

/// Result of [`remove_host_share`].
#[derive(Debug, Clone, Serialize)]
pub struct RemoveHostShareOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub slug: String,
    pub fqdn: String,
    pub shares_file: PathBuf,
    pub shares_seq: u64,
    pub gmk_epoch: u64,
    pub registry_synced: bool,
    pub hostd_signaled: bool,
    pub hostd_pid: Option<u32>,
    pub hostd_signal_note: Option<String>,
}

pub fn build_merged_host_share_entries(
    shares_file: Option<&LocalSharesFile>,
    streams_file: Option<&LocalStreamsFile>,
) -> anyhow::Result<Vec<HostShareEntry>> {
    let shares_len = shares_file.map_or(0, |f| f.shares.len());
    let streams_len = streams_file.map_or(0, |f| f.streams.len());
    let mut entries = Vec::with_capacity(shares_len + streams_len);
    let mut share_slugs = BTreeSet::new();

    if let Some(file) = shares_file {
        for spec in &file.shares {
            let kind = match spec.kind {
                LocalShareKind::Web => HostShareKind::Web,
                LocalShareKind::Folder => HostShareKind::Folder,
            };
            let entry = HostShareEntry {
                slug: spec.slug.clone(),
                kind,
                display_name: None,
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            };
            entry.validate()?;
            share_slugs.insert(spec.slug.clone());
            entries.push(entry);
        }
    }

    if let Some(file) = streams_file {
        for spec in &file.streams {
            if share_slugs.contains(&spec.service) {
                bail!(
                    "slug '{}' collides between shares.json and persistent listeners (streams.json); choose a unique slug or remove the conflicting share/listener first",
                    spec.service
                );
            }
            // Strictly publish discovery metadata only — NEVER target_tcp, target_unix,
            // or allowed_peers.
            // - TCP -> HostShareKind::Stream (default_port: None in v0.2.15 for v0.2.14 compat)
            // - UDP / TCP+UDP -> HostShareKind::Game (100% v0.2.14 wire-compatible, auto-derived
            //   default_port from target_tcp when >= 1024 and non-D-92).
            let entry = match spec.proto {
                hogman_hostd::config::GameProtocol::Tcp => HostShareEntry {
                    slug: spec.service.clone(),
                    kind: HostShareKind::Stream,
                    display_name: None,
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: spec.http_identity,
                    stream_allow_relay: !spec.direct_only,
                },
                hogman_hostd::config::GameProtocol::Udp => HostShareEntry {
                    slug: spec.service.clone(),
                    kind: HostShareKind::Game,
                    display_name: None,
                    game_proto: Some(GameProtocol::Udp),
                    default_port: spec
                        .target_tcp
                        .map(|a| a.port())
                        .filter(|&p| p >= HOST_SHARES_MIN_GAME_PORT && !is_denied_game_port(p)),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                hogman_hostd::config::GameProtocol::TcpUdp => HostShareEntry {
                    slug: spec.service.clone(),
                    kind: HostShareKind::Game,
                    display_name: None,
                    game_proto: Some(GameProtocol::TcpUdp),
                    default_port: spec
                        .target_tcp
                        .map(|a| a.port())
                        .filter(|&p| p >= HOST_SHARES_MIN_GAME_PORT && !is_denied_game_port(p)),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
            };
            entry.validate()?;
            entries.push(entry);
        }
    }

    entries.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(entries)
}

/// Strictly `HotKeychainStore`-only verified host context loader (`#5608` / `hogman apply`).
///
/// Never opens `OwnerKeyVault` or touches `sk_owner` on any code path. When `require_host_active`
/// is `false` (e.g. a client-only pen declaring only persistent `dials`), succeeds without
/// requiring `state.is_host_active(&rec.device_pubkey)`.
pub async fn load_verified_host_context_hot_only(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    pen_slug: &str,
    require_host_active: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<(
    PenClientRecord,
    Ed25519SecretKey,
    AuthorityState,
    Option<RegistryClient>,
)> {
    let initial_rec = resolve_pen(store, pen_slug)?.clone();
    if initial_rec.is_quarantined() {
        bail!(
            "pen '{}' is quarantined; run `hogman recover --pen {}` to recover ownership first",
            initial_rec.pen_slug,
            initial_rec.pen_slug
        );
    }
    if !matches!(initial_rec.status, PenLifecycleStatus::Active) {
        bail!(
            "pen '{}' is not active (status={:?})",
            initial_rec.pen_slug,
            initial_rec.status
        );
    }

    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_host = derive_pen_transport_key(&master_seed, &initial_rec.group_id);
    if sk_host.public_key() != initial_rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_host.public_key().to_hex(),
            initial_rec.device_pubkey.to_hex()
        );
    }

    let (state, client_opt) = if offline {
        let st = store
            .load_pen_authority_log(&initial_rec.group_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no verified local authority log found for pen '{}' in --offline mode",
                    initial_rec.pen_slug
                )
            })?;
        (st, None)
    } else {
        let client = RegistryClient::for_state_dir(
            store.root_dir(),
            initial_rec.registry_url.clone(),
            allow_insecure_http,
        )?;
        let (st, _) =
            sync_authority_state_from_registry(store, &client, &sk_host, &initial_rec.group_id)
                .await?;
        (st, Some(client))
    };

    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            initial_rec.pen_slug,
            initial_rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before applying configuration",
            initial_rec.pen_slug
        );
    }
    if require_host_active && !state.is_host_active(&initial_rec.device_pubkey) {
        let profile = initial_rec
            .directory
            .as_ref()
            .and_then(|d| d.members.get(&initial_rec.device_pubkey));
        let device_display = profile
            .map(|p| format_device_name_for_render(&p.device_name, &initial_rec.device_pubkey))
            .unwrap_or_else(|| format_short_device_fingerprint(&initial_rec.device_pubkey));
        let handle_display = profile
            .map(|p| sanitize_device_name_for_render(&p.handle))
            .unwrap_or_else(|| "<handle>".to_owned());
        let members_can_host = initial_rec
            .directory
            .as_ref()
            .is_none_or(|d| d.members_can_host);
        if !members_can_host {
            bail!(
                "Member hosting is disabled by pen policy; ask the pen owner to run 'hogman server enable @{handle_display}/{device_display} --pen {}' or enable member hosting with 'hogman pen policy {} --members-can-host on'.",
                initial_rec.pen_slug,
                initial_rec.pen_slug
            );
        }
        bail!(
            "Hosting is not enabled on this computer ({device_display}) for pen '{}'. Have the pen owner run: hogman server enable {handle_display} {device_display}",
            initial_rec.pen_slug
        );
    }

    let rec = store
        .get_pen(&initial_rec.group_id)
        .cloned()
        .unwrap_or(initial_rec);
    Ok((rec, sk_host, state, client_opt))
}

async fn load_verified_host_context(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    pen_slug: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<(
    PenClientRecord,
    Ed25519SecretKey,
    AuthorityState,
    Option<RegistryClient>,
)> {
    let initial_rec = resolve_pen(store, pen_slug)?.clone();
    if initial_rec.is_quarantined() {
        bail!(
            "pen '{}' is quarantined; run `hogman recover --pen {}` to recover ownership first",
            initial_rec.pen_slug,
            initial_rec.pen_slug
        );
    }

    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_host = derive_pen_transport_key(&master_seed, &initial_rec.group_id);
    if sk_host.public_key() != initial_rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_host.public_key().to_hex(),
            initial_rec.device_pubkey.to_hex()
        );
    }

    let (state, client_opt) = if offline {
        let st = store
            .load_pen_authority_log(&initial_rec.group_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no verified local authority log found for pen '{}' in --offline mode",
                    initial_rec.pen_slug
                )
            })?;
        (st, None)
    } else {
        let client = RegistryClient::for_state_dir(
            store.root_dir(),
            initial_rec.registry_url.clone(),
            allow_insecure_http,
        )?;
        let (st, _) =
            sync_authority_state_from_registry(store, &client, &sk_host, &initial_rec.group_id)
                .await?;
        (st, Some(client))
    };

    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            initial_rec.pen_slug,
            initial_rec.pen_slug
        );
    }
    if !state.is_host_active(&initial_rec.device_pubkey) {
        let profile = initial_rec
            .directory
            .as_ref()
            .and_then(|d| d.members.get(&initial_rec.device_pubkey));
        let device_display = profile
            .map(|p| format_device_name_for_render(&p.device_name, &initial_rec.device_pubkey))
            .unwrap_or_else(|| format_short_device_fingerprint(&initial_rec.device_pubkey));
        let handle_display = profile
            .map(|p| sanitize_device_name_for_render(&p.handle))
            .unwrap_or_else(|| "<handle>".to_owned());
        let is_owner = match open_owner_vault_readonly(store.root_dir())
            .inspect_owner_state(initial_rec.group_id)
        {
            Ok(info) => match info.matches_active_owner(&state.pk_owner()) {
                Ok(matched) => matched,
                Err(err) => {
                    tracing::warn!(
                        group_id = %initial_rec.group_id.to_hex(),
                        %err,
                        "failed inspecting owner signing key while formatting host enable hint"
                    );
                    false
                }
            },
            Err(err) => {
                tracing::warn!(
                    group_id = %initial_rec.group_id.to_hex(),
                    %err,
                    "failed inspecting owner vault while formatting host enable hint"
                );
                false
            }
        };
        if is_owner {
            bail!(
                "Hosting is not enabled on this computer ({device_display}). Run: hogman server enable {handle_display} {device_display}"
            );
        }
        let members_can_host = initial_rec
            .directory
            .as_ref()
            .is_none_or(|d| d.members_can_host);
        if !members_can_host {
            bail!(
                "Member hosting is disabled by pen policy; ask the pen owner to run 'hogman server enable @{handle_display}/{device_display} --pen {}' or enable member hosting with 'hogman pen policy {} --members-can-host on'.",
                initial_rec.pen_slug,
                initial_rec.pen_slug
            );
        }
        bail!(
            "Hosting is not enabled on this computer ({device_display}). Ask your pen owner to run: hogman server enable {handle_display} {device_display}"
        );
    }

    let rec = store
        .get_pen(&initial_rec.group_id)
        .cloned()
        .unwrap_or(initial_rec);
    Ok((rec, sk_host, state, client_opt))
}

enum LocalSharesMutation {
    Upsert {
        pen_slug: String,
        spec: Box<LocalShareSpec>,
    },
    Remove {
        slug: String,
    },
}

struct PersistHostSharesResult {
    shares_seq: u64,
    gmk_epoch: u64,
    registry_synced: bool,
    signal: HostdSignalOutcome,
}

fn apply_local_shares_mutation(
    shares_path: &Path,
    mutation: LocalSharesMutation,
) -> crate::Result<LocalSharesFile> {
    match mutation {
        LocalSharesMutation::Upsert { pen_slug, spec } => {
            let mut file = load_local_shares_file_optional(shares_path)
                .map_err(|e| crate::CliError::Config(e.to_string()))?
                .unwrap_or_else(|| LocalSharesFile::empty(Some(pen_slug.clone())));
            if file.pen_slug.is_none() {
                file.pen_slug = Some(pen_slug);
            }
            file.upsert_share(*spec);
            Ok(file)
        }
        LocalSharesMutation::Remove { slug } => {
            let mut file = load_local_shares_file_optional(shares_path)
                .map_err(|e| crate::CliError::Config(e.to_string()))?
                .ok_or_else(|| {
                    crate::CliError::Config(format!(
                        "no local shares file found at {}",
                        shares_path.display()
                    ))
                })?;
            if !file.remove_share(&slug) {
                return Err(crate::CliError::Config(format!(
                    "share '{slug}' not found in {}",
                    shares_path.display()
                )));
            }
            Ok(file)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sign_save_upload_and_signal(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    rec: &PenClientRecord,
    sk_host: &Ed25519SecretKey,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    mutation: LocalSharesMutation,
    shares_path: &Path,
    pid_path: &Path,
    pin_scope_key: Option<String>,
) -> anyhow::Result<PersistHostSharesResult> {
    let gmk = load_verified_pen_gmk(keychain, state)?;
    let current_gmk_epoch = state.gmk_epoch();
    let group_id = rec.group_id;
    let device_pubkey = rec.device_pubkey;

    let (next_seq, registry_synced) = if let Some(client) = client_opt {
        // Phase 1 (read-only under `.state.lock`): inspect current persisted record + `shares.json`
        // and construct candidate `local_file` + `SignedHostShares` WITHOUT writing `shares.json`
        // or advancing `local_host_shares_seq` on disk before the registry upload succeeds (`CC-10`).
        let mut mutation_opt = Some(mutation);
        let (expected_gmk_epoch, expected_local_seq, next_seq, local_file, entries, signed) = store
            .inspect_pen_locked(&group_id, |current_rec, root_dir| {
                if !matches!(current_rec.status, PenLifecycleStatus::Active) {
                    return Err(crate::CliError::Config(format!(
                        "pen '{}' is not active; refusing to update host shares",
                        current_rec.pen_slug
                    )));
                }
                if current_rec.owner_epoch == state.owner_epoch()
                    && current_gmk_epoch < current_rec.gmk_epoch
                {
                    return Err(crate::CliError::Config(format!(
                        "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                        current_gmk_epoch, current_rec.gmk_epoch
                    )));
                }
                let expected_gmk_epoch = current_rec.gmk_epoch;
                let expected_local_seq = current_rec.local_host_shares_seq;

                let mut preview_rec = current_rec.clone();
                if preview_rec.gmk_epoch != current_gmk_epoch {
                    preview_rec.reset_host_shares_for_new_epoch();
                }
                let prev_seq = {
                    let pinned_seq = preview_rec
                        .host_shares_pins
                        .get(&device_pubkey)
                        .filter(|(ep, _)| *ep == current_gmk_epoch)
                        .map_or(0, |(_, s)| *s);
                    preview_rec.local_host_shares_seq.max(pinned_seq)
                };
                let next_seq = prev_seq
                    .checked_add(1)
                    .ok_or_else(|| crate::CliError::Config("shares_seq overflow".to_owned()))?;

                let local_file = apply_local_shares_mutation(
                    shares_path,
                    mutation_opt.take().expect("mutation executed exactly once"),
                )?;
                let streams_path = default_streams_file_path(root_dir, &group_id);
                let streams_file = LocalStreamsFile::load_from_file_optional(&streams_path)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                let entries =
                    build_merged_host_share_entries(Some(&local_file), streams_file.as_ref())
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                let payload = HostSharesPayload {
                    group_id,
                    host_pubkey: device_pubkey,
                    gmk_epoch: current_gmk_epoch,
                    shares_seq: next_seq,
                    shares: entries.clone(),
                };
                let signed = encrypt_and_sign_host_shares(&gmk, sk_host, &payload)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;

                Ok((
                    expected_gmk_epoch,
                    expected_local_seq,
                    next_seq,
                    local_file,
                    entries,
                    signed,
                ))
            })?;

        // Phase 2: Perform registry upload strictly outside `.state.lock`. If this fails, local
        // `shares.json` and `local_host_shares_seq` remain completely untouched on disk.
        client.put_host_shares(sk_host, &group_id, &signed).await?;

        // Phase 3: ONLY AFTER `put_host_shares` succeeds, acquire `.state.lock`, verify no
        // concurrent writer advanced `local_host_shares_seq`, and atomically commit `shares.json`,
        // `local_host_shares_seq`, `host_shares_pins`, `cached_host_shares`, `pinned_share_hosts`,
        // and `logs/<gid>.json`.
        let mut local_file_opt = Some(local_file);
        let mut entries_opt = Some(entries);
        let mut pin_scope_opt = pin_scope_key;
        store.mutate_pen_with_log_if_current_and_locked_post_commit(
            &group_id,
            state,
            |updated_rec| {
                if !matches!(updated_rec.status, PenLifecycleStatus::Active) {
                    return Err(crate::CliError::Config(format!(
                        "pen '{}' is not active; refusing to commit host shares",
                        updated_rec.pen_slug
                    )));
                }
                if updated_rec.owner_epoch == state.owner_epoch()
                    && current_gmk_epoch < updated_rec.gmk_epoch
                {
                    return Err(crate::CliError::Config(format!(
                        "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                        current_gmk_epoch, updated_rec.gmk_epoch
                    )));
                }
                let seq_matches = (updated_rec.gmk_epoch == expected_gmk_epoch
                    && updated_rec.local_host_shares_seq == expected_local_seq)
                    || (expected_gmk_epoch < current_gmk_epoch
                        && updated_rec.gmk_epoch == current_gmk_epoch
                        && updated_rec.local_host_shares_seq == 0);
                if !seq_matches {
                    return Err(crate::CliError::Config(format!(
                        "concurrent host shares update detected while uploading to registry (expected epoch={expected_gmk_epoch} seq={expected_local_seq}, found epoch={} seq={}); retry the command",
                        updated_rec.gmk_epoch, updated_rec.local_host_shares_seq
                    )));
                }
                if updated_rec.gmk_epoch != current_gmk_epoch {
                    updated_rec.reset_host_shares_for_new_epoch();
                }
                if state.owner_epoch() > updated_rec.owner_epoch
                    || (state.owner_epoch() == updated_rec.owner_epoch
                        && state.head_seq() >= updated_rec.head_seq)
                {
                    updated_rec.record_verified_authority_head(state);
                    updated_rec.owner_epoch = state.owner_epoch();
                    updated_rec.is_host = state.is_host_active(&device_pubkey);
                }
                updated_rec.gmk_epoch = current_gmk_epoch;
                Ok(())
            },
            |updated_rec, _root_dir| {
                if let Some(local_file) = local_file_opt.take() {
                    save_local_shares_file(shares_path, &local_file)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                }
                updated_rec.local_host_shares_seq = updated_rec.local_host_shares_seq.max(next_seq);
                let prev_pin = updated_rec.host_shares_pins.get(&device_pubkey).copied();
                if prev_pin.is_none_or(|p| (current_gmk_epoch, next_seq) >= p)
                    && let Some(entries) = entries_opt.take()
                {
                    updated_rec
                        .host_shares_pins
                        .insert(device_pubkey, (current_gmk_epoch, next_seq));
                    updated_rec
                        .cached_host_shares
                        .insert(device_pubkey, entries);
                }
                updated_rec.reconcile_share_pins_with_state(state);
                if let Some(scope_key) = pin_scope_opt.take()
                    && !updated_rec.orphaned_share_slugs.contains(&scope_key)
                {
                    updated_rec
                        .pinned_share_hosts
                        .entry(scope_key)
                        .or_insert(device_pubkey);
                }
                Ok(())
            },
        )?;
        (next_seq, true)
    } else {
        // Offline mode: commit local `shares.json`, monotonic `local_host_shares_seq`, and
        // offline pins atomically under ONE exclusive `.state.lock`.
        let mut mutation_opt = Some(mutation);
        let mut offline_pin_scope = pin_scope_key;
        let (_, next_seq) = store.mutate_pen_with_log_if_current_and_locked_post_commit(
            &group_id,
            state,
            |updated_rec| {
                if !matches!(updated_rec.status, PenLifecycleStatus::Active) {
                    return Err(crate::CliError::Config(format!(
                        "pen '{}' is not active; refusing to update host shares",
                        updated_rec.pen_slug
                    )));
                }
                if updated_rec.owner_epoch == state.owner_epoch()
                    && current_gmk_epoch < updated_rec.gmk_epoch
                {
                    return Err(crate::CliError::Config(format!(
                        "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                        current_gmk_epoch, updated_rec.gmk_epoch
                    )));
                }
                if updated_rec.gmk_epoch != current_gmk_epoch {
                    updated_rec.reset_host_shares_for_new_epoch();
                }
                if state.owner_epoch() > updated_rec.owner_epoch
                    || (state.owner_epoch() == updated_rec.owner_epoch
                        && state.head_seq() >= updated_rec.head_seq)
                {
                    updated_rec.record_verified_authority_head(state);
                    updated_rec.owner_epoch = state.owner_epoch();
                    updated_rec.is_host = state.is_host_active(&device_pubkey);
                }
                updated_rec.gmk_epoch = current_gmk_epoch;
                Ok(())
            },
            |updated_rec, root_dir| {
                let prev_seq = {
                    let pinned_seq = updated_rec
                        .host_shares_pins
                        .get(&device_pubkey)
                        .filter(|(ep, _)| *ep == current_gmk_epoch)
                        .map_or(0, |(_, s)| *s);
                    updated_rec.local_host_shares_seq.max(pinned_seq)
                };
                let next_seq = prev_seq
                    .checked_add(1)
                    .ok_or_else(|| crate::CliError::Config("shares_seq overflow".to_owned()))?;

                let local_file = apply_local_shares_mutation(
                    shares_path,
                    mutation_opt.take().expect("mutation executed exactly once"),
                )?;
                let streams_path = default_streams_file_path(root_dir, &group_id);
                let streams_file = LocalStreamsFile::load_from_file_optional(&streams_path)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                let entries =
                    build_merged_host_share_entries(Some(&local_file), streams_file.as_ref())
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                let payload = HostSharesPayload {
                    group_id,
                    host_pubkey: device_pubkey,
                    gmk_epoch: current_gmk_epoch,
                    shares_seq: next_seq,
                    shares: entries.clone(),
                };
                let _signed = encrypt_and_sign_host_shares(&gmk, sk_host, &payload)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;

                save_local_shares_file(shares_path, &local_file)
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;

                updated_rec.local_host_shares_seq = updated_rec.local_host_shares_seq.max(next_seq);
                let prev_pin = updated_rec.host_shares_pins.get(&device_pubkey).copied();
                if prev_pin.is_none_or(|p| (current_gmk_epoch, next_seq) >= p) {
                    updated_rec
                        .host_shares_pins
                        .insert(device_pubkey, (current_gmk_epoch, next_seq));
                    updated_rec
                        .cached_host_shares
                        .insert(device_pubkey, entries);
                }
                updated_rec.reconcile_share_pins_with_state(state);
                if let Some(scope_key) = offline_pin_scope.take()
                    && !updated_rec.orphaned_share_slugs.contains(&scope_key)
                {
                    updated_rec
                        .pinned_share_hosts
                        .entry(scope_key)
                        .or_insert(device_pubkey);
                }
                Ok(next_seq)
            },
        )?;
        (next_seq, false)
    };

    let signal = signal_hostd_sighup_with_state_dir(pid_path, Some(store.root_dir()))?;
    Ok(PersistHostSharesResult {
        shares_seq: next_seq,
        gmk_epoch: current_gmk_epoch,
        registry_synced,
        signal,
    })
}

/// 1-command host share publish: verifies `is_host_active`, validates target strictly, writes
/// `0600` `shares.json`, encrypts & signs [`hogman_dag::SignedHostShares`] under pen `GMK`,
/// uploads to `hogman-registry` when `!offline`, and sends `SIGHUP` to local `hogman-hostd`.
pub async fn publish_host_share(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    req: PublishHostShareRequest,
) -> anyhow::Result<PublishHostShareOutcome> {
    validate_share_slug(&req.slug)?;
    let (rec, sk_host, state, client_opt) = load_verified_host_context(
        store,
        keychain,
        &req.pen_target.pen_slug,
        req.offline,
        req.allow_insecure_http,
    )
    .await?;

    let label = ShareLabel::new(&req.slug, &rec.pen_slug)?;
    let fqdn = label.to_fqdn(&rec.pen_apex)?;
    let shares_path = req
        .shares_file_override
        .unwrap_or_else(|| default_shares_file_path(store.root_dir(), &rec.group_id));
    let pid_path = req
        .pid_file_override
        .unwrap_or_else(|| default_hostd_pid_path(&shares_path));
    let cert_status_path = default_cert_status_path(&shares_path);

    let mut forbidden_folder_roots = vec![
        store.root_dir().to_path_buf(),
        store.root_dir().join("keys"),
    ];
    for file_path in [&shares_path, &cert_status_path, &pid_path] {
        if let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            forbidden_folder_roots.push(parent.to_path_buf());
        }
    }
    let policy = TargetValidationPolicy::with_forbidden_self_ports(req.forbidden_self_ports)
        .with_forbidden_folder_roots(forbidden_folder_roots);

    let (spec, share_kind) = match req.target {
        PublishShareTarget::Web { url, tls_pin } => {
            let parsed_url = validate_web_target(&url, &policy)?;
            if parsed_url.scheme() == "http" && tls_pin.is_some() {
                bail!("http:// web share must not set HTTPS-only tls_pin");
            }
            if let Some(ref pin) = tls_pin {
                hogman_hostd::config::parse_spki_sha256_pin(pin)?;
            }
            (
                LocalShareSpec {
                    slug: req.slug.clone(),
                    fqdn: Some(fqdn.clone()),
                    kind: LocalShareKind::Web,
                    upstream_url: Some(parsed_url.to_string()),
                    tls_pin,
                    root_dir: None,
                    direct_only: req.direct_only,
                },
                HostShareKind::Web,
            )
        }
        PublishShareTarget::Folder { root_dir } => {
            let validated_dir = validate_folder_target(&root_dir, &policy)?;
            (
                LocalShareSpec {
                    slug: req.slug.clone(),
                    fqdn: Some(fqdn.clone()),
                    kind: LocalShareKind::Folder,
                    upstream_url: None,
                    tls_pin: None,
                    root_dir: Some(validated_dir),
                    direct_only: req.direct_only,
                },
                HostShareKind::Folder,
            )
        }
    };

    // Fail fast on expired/missing HTTPS CertGrant (`v0.2.15` §3.3 / `RT-6`) BEFORE writing
    // `shares.json` or waiting on ACME. Offline freshly initialized pens (no grants yet) remain
    // allowed for offline staging, while any online host or any host with an expired grant fails
    // closed with exact remediation.
    if share_kind.requires_cert_grant() {
        let now_unix = super::unix_now_secs();
        let has_active_grant =
            super::active_cert_grant_expiry_for_scope(&state, &rec.device_pubkey, now_unix)
                .is_some();
        let has_expired_grant_for_host = state
            .active_grants()
            .values()
            .any(|g| g.host_pubkey == rec.device_pubkey && g.expires_at_unix <= now_unix);
        if !has_active_grant && (!req.offline || has_expired_grant_for_host) {
            let profile = rec
                .directory
                .as_ref()
                .and_then(|d| d.members.get(&rec.device_pubkey));
            let device_display = profile
                .map(|p| format_device_name_for_render(&p.device_name, &rec.device_pubkey))
                .unwrap_or_else(|| format_short_device_fingerprint(&rec.device_pubkey));
            let handle_display = profile
                .map(|p| sanitize_device_name_for_render(&p.handle))
                .unwrap_or_else(|| "<handle>".to_owned());
            let is_owner = open_owner_vault_readonly(store.root_dir())
                .inspect_owner_state(rec.group_id)
                .ok()
                .and_then(|info| info.matches_active_owner(&state.pk_owner()).ok())
                .unwrap_or(false);
            let owner_action = if is_owner {
                format!(
                    "Re-issue a 90-day certificate grant by running:\n  hogman server enable @{handle_display}/{device_display} --pen {}",
                    rec.pen_slug
                )
            } else {
                format!(
                    "Ask the pen owner to re-issue a 90-day certificate grant by running:\n  hogman server enable @{handle_display}/{device_display} --pen {}",
                    rec.pen_slug
                )
            };
            bail!(
                "this device's initial HTTPS certificate grant in pen '{}' expired unused.\n{owner_action}\n(TCP/UDP listeners via 'hogman listen' do not require a certificate grant.)",
                rec.pen_slug
            );
        }
    }

    let scope_key = canonical_share_scope_key(&req.slug);
    let persisted = sign_save_upload_and_signal(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        LocalSharesMutation::Upsert {
            pen_slug: rec.pen_slug.clone(),
            spec: Box::new(spec),
        },
        &shares_path,
        &pid_path,
        Some(scope_key),
    )
    .await?;

    Ok(PublishHostShareOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        slug: req.slug,
        url: format!("https://{fqdn}/"),
        fqdn,
        kind: share_kind,
        direct_only: req.direct_only,
        shares_file: shares_path,
        shares_seq: persisted.shares_seq,
        gmk_epoch: persisted.gmk_epoch,
        registry_synced: persisted.registry_synced,
        hostd_signaled: persisted.signal.signaled,
        hostd_pid: persisted.signal.pid,
        hostd_signal_note: persisted.signal.note,
    })
}

/// Removes a locally hosted share from `shares.json`, publishes an updated
/// [`hogman_dag::SignedHostShares`] blob to `hogman-registry` when `!offline`, and sends `SIGHUP`
/// to local `hogman-hostd`.
#[allow(clippy::too_many_arguments)]
pub async fn remove_host_share(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    pen_target: &PenTarget,
    slug: &str,
    shares_file_override: Option<PathBuf>,
    pid_file_override: Option<PathBuf>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RemoveHostShareOutcome> {
    validate_share_slug(slug)?;
    let (rec, sk_host, state, client_opt) = load_verified_host_context(
        store,
        keychain,
        &pen_target.pen_slug,
        offline,
        allow_insecure_http,
    )
    .await?;

    let label = ShareLabel::new(slug, &rec.pen_slug)?;
    let fqdn = label.to_fqdn(&rec.pen_apex)?;
    let shares_path = shares_file_override
        .unwrap_or_else(|| default_shares_file_path(store.root_dir(), &rec.group_id));
    let pid_path = pid_file_override.unwrap_or_else(|| default_hostd_pid_path(&shares_path));

    let persisted = sign_save_upload_and_signal(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        LocalSharesMutation::Remove {
            slug: slug.to_owned(),
        },
        &shares_path,
        &pid_path,
        None,
    )
    .await?;

    Ok(RemoveHostShareOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        slug: slug.to_owned(),
        fqdn,
        shares_file: shares_path,
        shares_seq: persisted.shares_seq,
        gmk_epoch: persisted.gmk_epoch,
        registry_synced: persisted.registry_synced,
        hostd_signaled: persisted.signal.signaled,
        hostd_pid: persisted.signal.pid,
        hostd_signal_note: persisted.signal.note,
    })
}

/// Request parameters for [`publish_hostd_shares`].
#[derive(Debug, Clone)]
pub struct PublishHostdSharesRequest {
    pub config_path: PathBuf,
    pub pen: Option<String>,
    pub key_file_override: Option<PathBuf>,
    pub shares_file_override: Option<PathBuf>,
    pub streams_file_override: Option<PathBuf>,
    pub offline: bool,
    pub allow_insecure_http: bool,
}

/// Secret-free summary of one effective share published from `hostd.json` (+ optional `shares_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublishedHostdShareSummary {
    pub slug: String,
    pub fqdn: String,
    pub url: String,
    pub kind: HostShareKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<GameProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,
}

/// Secret-free result of [`publish_hostd_shares`].
#[derive(Debug, Clone, Serialize)]
pub struct PublishHostdSharesOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    pub host_pubkey: Ed25519PublicKey,
    pub config_path: PathBuf,
    pub shares: Vec<PublishedHostdShareSummary>,
    pub shares_seq: u64,
    pub gmk_epoch: u64,
    pub registry_synced: bool,
    pub changed: bool,
}

enum OnlineHostdPublishPlan {
    Unchanged {
        expected_gmk_epoch: u64,
        expected_local_seq: u64,
        expected_host_pin: Option<(u64, u64)>,
        existing_seq: u64,
    },
    Upload {
        expected_gmk_epoch: u64,
        expected_local_seq: u64,
        expected_host_pin: Option<(u64, u64)>,
        next_seq: u64,
        signed: hogman_dag::SignedHostShares,
    },
}

/// Reads an existing `hostd.json` (plus optional `shares_file` and `streams_file`) strictly
/// read-only, validates all pins, host identity, and share/stream targets identically to
/// `hogman-hostd serve` (with lexical-only UDS validation when `cfg.sealed_sidecar == true`),
/// and publishes a host-signed, GMK-encrypted [`hogman_dag::SignedHostShares`] blob to
/// `hogman-registry` without giving `hogman-hostd` runtime access to `GMK` and without mutating
/// `hostd.json`, `hostd.key`, `shares.json`, `streams.json`, `acme/`, or `hostd.pid` (and never
/// sending `SIGHUP`).
///
/// When `--key-file` (`req.key_file_override`) is passed, allows an enrolled operator workstation
/// holding the pen `GMK` to sign `SignedHostShares` for a GMK-free sidecar using
/// `cfg.load_host_secret_key()` after verifying `state.is_host_active(&cfg_host_pk)` (`DX P1-3`).
///
/// Idempotent: when the already-published share catalog at `current_gmk_epoch` matches the
/// resolved effective shares + streams (and is not a rollback), no `PUT` is sent and
/// `shares_seq` is not bumped (`changed: false`).
pub async fn publish_hostd_shares(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    req: PublishHostdSharesRequest,
) -> anyhow::Result<PublishHostdSharesOutcome> {
    // 1. Load HostdConfig strictly read-only (enforces O_NOFOLLOW, regular file, 0600/0400, UID, 1 MiB).
    let mut cfg = hogman_hostd::config::HostdConfig::load_from_file_unvalidated(&req.config_path)
        .with_context(|| format!("failed to load hostd config {}", req.config_path.display()))?;

    // 2. Apply optional CLI overrides matching `hogman-hostd/src/cli.rs` without downgrading
    //    `cfg.allow_insecure_http`.
    let has_key_file_override = req.key_file_override.is_some();
    if let Some(kf) = req.key_file_override {
        cfg.host_secret_key_hex.clear();
        cfg.host_secret_key_file = Some(kf);
    }
    if let Some(sf) = req.shares_file_override {
        cfg.shares_file = Some(sf);
    }
    if let Some(stf) = req.streams_file_override {
        cfg.streams_file = Some(stf);
    }

    // 3. Validate config, extract Genesis pin and host secret key (`ZeroizeOnDrop`), then scrub
    //    any inline hex copy on `cfg` immediately.
    cfg.validate()
        .with_context(|| format!("invalid hostd config {}", req.config_path.display()))?;
    let (cfg_genesis_hash, cfg_pk_owner) = cfg
        .pinned_genesis()
        .context("hostd config missing mandatory Genesis pin")?;
    let cfg_host_sk = cfg
        .load_host_secret_key()
        .context("failed to load host secret key from hostd config")?;
    let cfg_host_pk = cfg_host_sk.public_key();
    cfg.scrub_secret_key();

    // 4. Reload ClientStore and resolve pen strictly against `cfg.group_id`.
    store.reload()?;
    let initial_rec = match req.pen.as_deref() {
        Some(pen_arg) => {
            let rec = resolve_pen(store, pen_arg)?.clone();
            if rec.group_id != cfg.group_id {
                bail!(
                    "--pen {:?} resolved to group_id {}, which does not match hostd config group_id {}",
                    pen_arg,
                    rec.group_id.to_hex(),
                    cfg.group_id.to_hex()
                );
            }
            rec
        }
        None => store.get_pen(&cfg.group_id).cloned().ok_or_else(|| {
            anyhow::anyhow!(
                "pen {} from hostd config {} not found in local state",
                cfg.group_id.to_hex(),
                req.config_path.display()
            )
        })?,
    };

    // 5. Verify exact cross-checks before any network or crypto operations.
    if cfg.pen_apex != initial_rec.pen_apex {
        bail!(
            "hostd config pen_apex {:?} does not match local pen '{}' apex {:?}",
            cfg.pen_apex,
            initial_rec.pen_slug,
            initial_rec.pen_apex
        );
    }
    if cfg_genesis_hash != initial_rec.genesis_hash {
        bail!(
            "hostd config pinned_genesis_hash {} does not match local pen '{}' genesis_hash {}",
            cfg_genesis_hash.to_hex(),
            initial_rec.pen_slug,
            initial_rec.genesis_hash.to_hex()
        );
    }
    if cfg_pk_owner != initial_rec.genesis_pk_owner {
        bail!(
            "hostd config pinned_pk_owner {} does not match local pen '{}' genesis_pk_owner {}",
            cfg_pk_owner.to_hex(),
            initial_rec.pen_slug,
            initial_rec.genesis_pk_owner.to_hex()
        );
    }
    let is_delegated_sidecar_key = has_key_file_override && cfg_host_pk != initial_rec.device_pubkey;
    if !is_delegated_sidecar_key && cfg_host_pk != initial_rec.device_pubkey {
        bail!(
            "hostd config host public key {} does not match local pen '{}' device_pubkey {} (pass --key-file <hostd.key> to publish shares for a separate active host from this workstation)",
            cfg_host_pk.to_hex(),
            initial_rec.pen_slug,
            initial_rec.device_pubkey.to_hex()
        );
    }
    crate::dev_guard::reject_prod_domain_in_dev_client("pen_apex", &cfg.pen_apex)?;

    // 6. Verify active host context and Layer-0 authority state.
    let (rec, sk_host, state, client_opt) = if is_delegated_sidecar_key {
        if initial_rec.is_quarantined() {
            bail!(
                "pen '{}' is quarantined; run `hogman recover --pen {}` to recover ownership first",
                initial_rec.pen_slug,
                initial_rec.pen_slug
            );
        }
        let master_seed = load_or_init_master_seed(keychain)?;
        let sk_local = derive_pen_transport_key(&master_seed, &initial_rec.group_id);
        if sk_local.public_key() != initial_rec.device_pubkey {
            bail!(
                "derived local device_pubkey {} does not match pinned pen record {}",
                sk_local.public_key().to_hex(),
                initial_rec.device_pubkey.to_hex()
            );
        }
        let (st, client_opt) = if req.offline {
            let st = store
                .load_pen_authority_log(&initial_rec.group_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no verified local authority log found for pen '{}' in --offline mode",
                        initial_rec.pen_slug
                    )
                })?;
            (st, None)
        } else {
            let client = RegistryClient::for_state_dir(
                store.root_dir(),
                initial_rec.registry_url.clone(),
                req.allow_insecure_http,
            )?;
            let (st, _) = sync_authority_state_from_registry(
                store,
                &client,
                &sk_local,
                &initial_rec.group_id,
            )
            .await?;
            (st, Some(client))
        };
        if st.is_frozen() {
            bail!(
                "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
                initial_rec.pen_slug,
                initial_rec.pen_slug
            );
        }
        if !st.is_host_active(&cfg_host_pk) {
            bail!(
                "host public key {} from --key-file is not an active server (`is_host=true`) in pen '{}'",
                cfg_host_pk.to_hex(),
                initial_rec.pen_slug
            );
        }
        let refreshed_rec = store
            .get_pen(&initial_rec.group_id)
            .cloned()
            .unwrap_or(initial_rec);
        (refreshed_rec, cfg_host_sk, st, client_opt)
    } else {
        let (rec, sk_host, state, client_opt) = load_verified_host_context(
            store,
            keychain,
            &initial_rec.group_id.to_hex(),
            req.offline,
            req.allow_insecure_http,
        )
        .await?;
        if sk_host.public_key() != cfg_host_pk {
            bail!(
                "derived local host signing key {} does not match hostd config host public key {}",
                sk_host.public_key().to_hex(),
                cfg_host_pk.to_hex()
            );
        }
        (rec, sk_host, state, client_opt)
    };
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before publishing host shares",
            rec.pen_slug
        );
    }

    // 7. Load verified GMK with clear guidance if GMK rotated and has not been unwrapped yet.
    let gmk = load_verified_pen_gmk(keychain, &state).with_context(|| {
        format!(
            "pen encryption key is unavailable for pen '{}'; run `hogman sync --pen {}` first",
            rec.pen_slug, rec.pen_slug
        )
    })?;

    // 8. Build TargetValidationPolicy merging hostd's own forbidden folder roots with
    //    ClientStore's root_dir and keys dir (with_forbidden_folder_roots appends without replacing).
    let target_policy = cfg
        .target_validation_policy(std::iter::empty())
        .with_forbidden_folder_roots([
            store.root_dir().to_path_buf(),
            store.root_dir().join("keys"),
        ]);

    // 9. Resolve effective shares identically to `hogman-hostd serve`, plus optional `streams_file`
    //    (using lexical-only UDS validation when `cfg.sealed_sidecar == true`).
    let effective_shares = cfg.resolve_effective_shares(&target_policy).with_context(|| {
        format!(
            "failed to resolve effective shares from {}",
            req.config_path.display()
        )
    })?;

    let effective_streams: Option<LocalStreamsFile> = if let Some(ref streams_path) =
        cfg.streams_file
    {
        match LocalStreamsFile::load_from_file_optional(streams_path).with_context(|| {
            format!(
                "failed to load local streams file {}",
                streams_path.display()
            )
        })? {
            Some(file) => {
                if cfg.sealed_sidecar {
                    file.validate_lexical_for_sidecar_publish().with_context(|| {
                        format!(
                            "failed lexical sealed-sidecar validation for streams file {}",
                            streams_path.display()
                        )
                    })?;
                } else {
                    let mut prefixes = vec![
                        store.root_dir().to_path_buf(),
                        store.root_dir().join("keys"),
                    ];
                    if let Ok(canon) = std::fs::canonicalize(store.root_dir())
                        && !prefixes.contains(&canon)
                    {
                        prefixes.push(canon);
                    }
                    let dg =
                        hogman_hostd::ssrf::DialGuard::new().with_forbidden_unix_prefixes(prefixes);
                    for addr in &cfg.bind_addrs {
                        dg.add_forbidden_port(addr.port());
                    }
                    file.to_listener_specs(
                        Some(&rec.pen_slug),
                        &cfg.pen_apex,
                        cfg.upstream_policy,
                        &dg,
                        cfg.sealed_sidecar,
                    )
                        .with_context(|| {
                            format!("failed validating streams file {}", streams_path.display())
                        })?;
                }
                Some(file)
            }
            None => None,
        }
    } else {
        None
    };

    // 10. Convert each resolved ShareConfig and LocalStreamSpec into HostShareEntry + secret-free summary.
    let mut seen_slugs = BTreeSet::new();
    let streams_len = effective_streams.as_ref().map_or(0, |f| f.streams.len());
    let mut entries = Vec::with_capacity(effective_shares.len() + streams_len);
    let mut summaries = Vec::with_capacity(effective_shares.len() + streams_len);

    for (share, _policy) in &effective_shares {
        let parsed = hogman_acme::ShareFqdn::parse(&share.fqdn, &cfg.pen_apex)
            .with_context(|| format!("invalid share FQDN {:?}", share.fqdn))?;
        if parsed.pen() != rec.pen_slug {
            bail!(
                "share FQDN {:?} targets pen {:?}, which does not match local pen {:?}",
                parsed.as_str(),
                parsed.pen(),
                rec.pen_slug
            );
        }
        let slug = parsed.share().to_owned();
        if !seen_slugs.insert(slug.clone()) {
            bail!(
                "duplicate share slug {:?} resolved from {}",
                slug,
                req.config_path.display()
            );
        }
        let kind = match &share.target {
            hogman_hostd::config::UpstreamTarget::Http { .. }
            | hogman_hostd::config::UpstreamTarget::Https { .. }
            | hogman_hostd::config::UpstreamTarget::UnixSocket { .. } => HostShareKind::Web,
            hogman_hostd::config::UpstreamTarget::StaticFolder { .. } => HostShareKind::Folder,
        };

        let entry = HostShareEntry {
            slug: slug.clone(),
            kind,
            display_name: None,
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        entry.validate()?;

        let fqdn = parsed.as_str().to_owned();
        let url = format!("https://{fqdn}/");
        entries.push(entry);
        summaries.push(PublishedHostdShareSummary {
            slug,
            fqdn,
            url,
            kind,
            display_name: None,
            game_proto: None,
            default_port: None,
        });
    }

    if let Some(ref streams_file) = effective_streams {
        for spec in &streams_file.streams {
            if !seen_slugs.insert(spec.service.clone()) {
                bail!(
                    "slug '{}' collides between shares and streams_file in {}",
                    spec.service,
                    req.config_path.display()
                );
            }
            // Strictly publish discovery metadata only — NEVER target_tcp, target_unix,
            // or allowed_peers.
            match spec.proto {
                hogman_hostd::config::GameProtocol::Tcp => {
                    let entry = HostShareEntry {
                        slug: spec.service.clone(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        game_proto: None,
                        default_port: None,
                        stream_http_identity: spec.http_identity,
                        stream_allow_relay: !spec.direct_only,
                    };
                    entry.validate()?;
                    entries.push(entry);
                    summaries.push(PublishedHostdShareSummary {
                        slug: spec.service.clone(),
                        fqdn: spec.service.clone(),
                        url: format!("hogman-stream://{}", spec.service),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        game_proto: None,
                        default_port: None,
                    });
                }
                hogman_hostd::config::GameProtocol::Udp
                | hogman_hostd::config::GameProtocol::TcpUdp => {
                    let dag_proto = match spec.proto {
                        hogman_hostd::config::GameProtocol::Udp => GameProtocol::Udp,
                        hogman_hostd::config::GameProtocol::TcpUdp => GameProtocol::TcpUdp,
                        hogman_hostd::config::GameProtocol::Tcp => unreachable!(),
                    };
                    let default_port = spec
                        .target_tcp
                        .map(|a| a.port())
                        .filter(|&p| p >= HOST_SHARES_MIN_GAME_PORT && !is_denied_game_port(p));
                    let label = ShareLabel::new(&spec.service, &rec.pen_slug)?;
                    let fqdn = label.to_fqdn(&cfg.pen_apex)?;
                    let entry = HostShareEntry {
                        slug: spec.service.clone(),
                        kind: HostShareKind::Game,
                        display_name: None,
                        game_proto: Some(dag_proto),
                        default_port,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    };
                    entry.validate()?;
                    entries.push(entry);
                    summaries.push(PublishedHostdShareSummary {
                        slug: spec.service.clone(),
                        fqdn,
                        url: format!("hogman-connect://{}", spec.service),
                        kind: HostShareKind::Game,
                        display_name: None,
                        game_proto: Some(dag_proto),
                        default_port,
                    });
                }
            }
        }
    }

    entries.sort_by(|a, b| a.slug.cmp(&b.slug));
    summaries.sort_by(|a, b| a.slug.cmp(&b.slug));

    // 11. Idempotent CC-10 3-phase crash-safe upload (or single-lock offline commit).
    //     NEVER writes hostd.json, hostd.key, shares.json, streams.json, acme/, or hostd.pid,
    //     and NEVER sends SIGHUP.
    let current_gmk_epoch = state.gmk_epoch();
    let group_id = rec.group_id;
    let target_host_pk = cfg_host_pk;
    let local_device_pk = rec.device_pubkey;

    let (shares_seq, registry_synced, changed) = if let Some(client) = client_opt.as_ref() {
        // Fetch current host shares outside `.state.lock` to enforce idempotency and avoid
        // sequence collisions against a newer registry record.
        let remote_list = client.get_host_shares(&sk_host, &group_id).await?;
        let remote_same_epoch = if let Some(item) = remote_list
            .hosts
            .iter()
            .filter(|h| h.host_pubkey == target_host_pk && h.gmk_epoch == current_gmk_epoch)
            .max_by_key(|h| h.shares_seq)
        {
            let payload =
                verify_and_decrypt_host_shares(&gmk, &group_id, &target_host_pk, &item.signed)
                    .context(
                        "failed to verify and decrypt existing remote SignedHostShares for this host",
                    )?;
            Some((item.shares_seq, payload))
        } else {
            None
        };

        // Phase 1 (read-only under `.state.lock`): check lifecycle, epoch monotonicity, idempotency,
        // and construct candidate SignedHostShares without mutating disk before PUT succeeds.
        let plan = store.inspect_pen_locked(&group_id, |current_rec, _root_dir| {
            if !matches!(current_rec.status, PenLifecycleStatus::Active) {
                return Err(crate::CliError::Config(format!(
                    "pen '{}' is not active; refusing to publish host shares",
                    current_rec.pen_slug
                )));
            }
            if current_rec.owner_epoch == state.owner_epoch()
                && current_gmk_epoch < current_rec.gmk_epoch
            {
                return Err(crate::CliError::Config(format!(
                    "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                    current_gmk_epoch, current_rec.gmk_epoch
                )));
            }
            let expected_gmk_epoch = current_rec.gmk_epoch;
            let expected_local_seq = current_rec.local_host_shares_seq;
            let expected_host_pin = current_rec.host_shares_pins.get(&target_host_pk).copied();

            let mut preview_rec = current_rec.clone();
            if preview_rec.gmk_epoch != current_gmk_epoch {
                preview_rec.reset_host_shares_for_new_epoch();
            }
            let prev_local_seq = {
                let pinned_seq = preview_rec
                    .host_shares_pins
                    .get(&target_host_pk)
                    .filter(|(ep, _)| *ep == current_gmk_epoch)
                    .map_or(0, |(_, s)| *s);
                if is_delegated_sidecar_key {
                    pinned_seq
                } else {
                    preview_rec.local_host_shares_seq.max(pinned_seq)
                }
            };

            if let Some((remote_seq, ref remote_payload)) = remote_same_epoch
                && remote_seq > 0
                && remote_seq >= prev_local_seq
                && remote_payload.shares == entries
            {
                return Ok(OnlineHostdPublishPlan::Unchanged {
                    expected_gmk_epoch,
                    expected_local_seq,
                    expected_host_pin,
                    existing_seq: remote_seq,
                });
            }

            let base_seq =
                prev_local_seq.max(remote_same_epoch.as_ref().map_or(0, |(seq, _)| *seq));
            let next_seq = base_seq
                .checked_add(1)
                .ok_or_else(|| crate::CliError::Config("shares_seq overflow".to_owned()))?;

            let payload = HostSharesPayload {
                group_id,
                host_pubkey: target_host_pk,
                gmk_epoch: current_gmk_epoch,
                shares_seq: next_seq,
                shares: entries.clone(),
            };
            let signed = encrypt_and_sign_host_shares(&gmk, &sk_host, &payload)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;

            Ok(OnlineHostdPublishPlan::Upload {
                expected_gmk_epoch,
                expected_local_seq,
                expected_host_pin,
                next_seq,
                signed,
            })
        })?;

        let (expected_gmk_epoch, expected_local_seq, expected_host_pin, committed_seq, changed) =
            match plan {
                OnlineHostdPublishPlan::Unchanged {
                    expected_gmk_epoch,
                    expected_local_seq,
                    expected_host_pin,
                    existing_seq,
                } => (
                    expected_gmk_epoch,
                    expected_local_seq,
                    expected_host_pin,
                    existing_seq,
                    false,
                ),
                OnlineHostdPublishPlan::Upload {
                    expected_gmk_epoch,
                    expected_local_seq,
                    expected_host_pin,
                    next_seq,
                    signed,
                } => {
                    // Phase 2 (strictly outside `.state.lock`): upload SignedHostShares to registry.
                    client.put_host_shares(&sk_host, &group_id, &signed).await?;
                    (
                        expected_gmk_epoch,
                        expected_local_seq,
                        expected_host_pin,
                        next_seq,
                        true,
                    )
                }
            };

        // Phase 3 (under `.state.lock`): CAS-verified commit of local host-shares pins/cache
        // and reconciled share host pins without touching hostd files.
        let mut entries_opt = Some(entries);
        store.mutate_pen_with_log_if_current_and_locked_post_commit(
            &group_id,
            &state,
            |updated_rec| {
                if !matches!(updated_rec.status, PenLifecycleStatus::Active) {
                    return Err(crate::CliError::Config(format!(
                        "pen '{}' is not active; refusing to commit host shares",
                        updated_rec.pen_slug
                    )));
                }
                if updated_rec.owner_epoch == state.owner_epoch()
                    && current_gmk_epoch < updated_rec.gmk_epoch
                {
                    return Err(crate::CliError::Config(format!(
                        "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                        current_gmk_epoch, updated_rec.gmk_epoch
                    )));
                }
                let seq_matches = if is_delegated_sidecar_key {
                    let cur_pin = updated_rec.host_shares_pins.get(&target_host_pk).copied();
                    (updated_rec.gmk_epoch == expected_gmk_epoch && cur_pin == expected_host_pin)
                        || (expected_gmk_epoch < current_gmk_epoch
                            && updated_rec.gmk_epoch == current_gmk_epoch
                            && cur_pin.is_none())
                } else {
                    (updated_rec.gmk_epoch == expected_gmk_epoch
                        && updated_rec.local_host_shares_seq == expected_local_seq)
                        || (expected_gmk_epoch < current_gmk_epoch
                            && updated_rec.gmk_epoch == current_gmk_epoch
                            && updated_rec.local_host_shares_seq == 0)
                };
                if !seq_matches {
                    return Err(crate::CliError::Config(format!(
                        "concurrent host shares update detected while publishing to registry (expected epoch={expected_gmk_epoch} seq={expected_local_seq}, found epoch={} seq={}); retry the command",
                        updated_rec.gmk_epoch, updated_rec.local_host_shares_seq
                    )));
                }
                if updated_rec.gmk_epoch != current_gmk_epoch {
                    updated_rec.reset_host_shares_for_new_epoch();
                }
                if state.owner_epoch() > updated_rec.owner_epoch
                    || (state.owner_epoch() == updated_rec.owner_epoch
                        && state.head_seq() >= updated_rec.head_seq)
                {
                    updated_rec.record_verified_authority_head(&state);
                    updated_rec.owner_epoch = state.owner_epoch();
                    updated_rec.is_host = state.is_host_active(&local_device_pk);
                }
                updated_rec.gmk_epoch = current_gmk_epoch;
                Ok(())
            },
            |updated_rec, _root_dir| {
                if !is_delegated_sidecar_key {
                    updated_rec.local_host_shares_seq =
                        updated_rec.local_host_shares_seq.max(committed_seq);
                }
                let prev_pin = updated_rec.host_shares_pins.get(&target_host_pk).copied();
                let committed_entries = entries_opt.take().unwrap_or_default();
                if prev_pin.is_none_or(|p| (current_gmk_epoch, committed_seq) >= p) {
                    updated_rec
                        .host_shares_pins
                        .insert(target_host_pk, (current_gmk_epoch, committed_seq));
                    updated_rec
                        .cached_host_shares
                        .insert(target_host_pk, committed_entries.clone());
                }
                updated_rec.reconcile_share_pins_with_state(&state);
                for entry in &committed_entries {
                    if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder) {
                        continue;
                    }
                    let scope_key = canonical_share_scope_key(&entry.slug);
                    if !updated_rec.orphaned_share_slugs.contains(&scope_key) {
                        updated_rec
                            .pinned_share_hosts
                            .entry(scope_key)
                            .or_insert(target_host_pk);
                    }
                }
                Ok(())
            },
        )?;

        (committed_seq, true, changed)
    } else {
        // Offline mode: single exclusive `.state.lock` commit with idempotency check.
        let mut entries_opt = Some(entries);
        let (_, (committed_seq, changed)) = store
            .mutate_pen_with_log_if_current_and_locked_post_commit(
                &group_id,
                &state,
                |updated_rec| {
                    if !matches!(updated_rec.status, PenLifecycleStatus::Active) {
                        return Err(crate::CliError::Config(format!(
                            "pen '{}' is not active; refusing to publish host shares",
                            updated_rec.pen_slug
                        )));
                    }
                    if updated_rec.owner_epoch == state.owner_epoch()
                        && current_gmk_epoch < updated_rec.gmk_epoch
                    {
                        return Err(crate::CliError::Config(format!(
                            "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                            current_gmk_epoch, updated_rec.gmk_epoch
                        )));
                    }
                    if updated_rec.gmk_epoch != current_gmk_epoch {
                        updated_rec.reset_host_shares_for_new_epoch();
                    }
                    if state.owner_epoch() > updated_rec.owner_epoch
                        || (state.owner_epoch() == updated_rec.owner_epoch
                            && state.head_seq() >= updated_rec.head_seq)
                    {
                        updated_rec.record_verified_authority_head(&state);
                        updated_rec.owner_epoch = state.owner_epoch();
                        updated_rec.is_host = state.is_host_active(&local_device_pk);
                    }
                    updated_rec.gmk_epoch = current_gmk_epoch;
                    Ok(())
                },
                |updated_rec, _root_dir| {
                    let candidate_entries = entries_opt.take().unwrap_or_default();
                    if let Some(&(pin_epoch, existing_seq)) =
                        updated_rec.host_shares_pins.get(&target_host_pk)
                        && pin_epoch == current_gmk_epoch
                        && existing_seq > 0
                        && updated_rec.cached_host_shares.get(&target_host_pk)
                            == Some(&candidate_entries)
                    {
                        if !is_delegated_sidecar_key {
                            updated_rec.local_host_shares_seq =
                                updated_rec.local_host_shares_seq.max(existing_seq);
                        }
                        updated_rec.reconcile_share_pins_with_state(&state);
                        for entry in &candidate_entries {
                            if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder) {
                                continue;
                            }
                            let scope_key = canonical_share_scope_key(&entry.slug);
                            if !updated_rec.orphaned_share_slugs.contains(&scope_key) {
                                updated_rec
                                    .pinned_share_hosts
                                    .entry(scope_key)
                                    .or_insert(target_host_pk);
                            }
                        }
                        return Ok((existing_seq, false));
                    }

                    let prev_seq = {
                        let pinned_seq = updated_rec
                            .host_shares_pins
                            .get(&target_host_pk)
                            .filter(|(ep, _)| *ep == current_gmk_epoch)
                            .map_or(0, |(_, s)| *s);
                        if is_delegated_sidecar_key {
                            pinned_seq
                        } else {
                            updated_rec.local_host_shares_seq.max(pinned_seq)
                        }
                    };
                    let next_seq = prev_seq
                        .checked_add(1)
                        .ok_or_else(|| crate::CliError::Config("shares_seq overflow".to_owned()))?;

                    let payload = HostSharesPayload {
                        group_id,
                        host_pubkey: target_host_pk,
                        gmk_epoch: current_gmk_epoch,
                        shares_seq: next_seq,
                        shares: candidate_entries.clone(),
                    };
                    let _signed = encrypt_and_sign_host_shares(&gmk, &sk_host, &payload)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;

                    if !is_delegated_sidecar_key {
                        updated_rec.local_host_shares_seq =
                            updated_rec.local_host_shares_seq.max(next_seq);
                    }
                    let prev_pin = updated_rec.host_shares_pins.get(&target_host_pk).copied();
                    if prev_pin.is_none_or(|p| (current_gmk_epoch, next_seq) >= p) {
                        updated_rec
                            .host_shares_pins
                            .insert(target_host_pk, (current_gmk_epoch, next_seq));
                        updated_rec
                            .cached_host_shares
                            .insert(target_host_pk, candidate_entries.clone());
                    }
                    updated_rec.reconcile_share_pins_with_state(&state);
                    for entry in &candidate_entries {
                        if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder) {
                            continue;
                        }
                        let scope_key = canonical_share_scope_key(&entry.slug);
                        if !updated_rec.orphaned_share_slugs.contains(&scope_key) {
                            updated_rec
                                .pinned_share_hosts
                                .entry(scope_key)
                                .or_insert(target_host_pk);
                        }
                    }
                    Ok((next_seq, true))
                },
            )?;
        (committed_seq, false, changed)
    };

    Ok(PublishHostdSharesOutcome {
        group_id,
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        host_pubkey: target_host_pk,
        config_path: req.config_path,
        shares: summaries,
        shares_seq,
        gmk_epoch: current_gmk_epoch,
        registry_synced,
        changed,
    })
}

/// Request parameters for [`publish_host_stream_service`] / [`publish_host_stream_service_with_validator`].
#[derive(Debug, Clone)]
pub struct PublishHostStreamRequest {
    pub pen_target: PenTarget,
    pub spec: LocalStreamSpec,
    pub offline: bool,
    pub allow_insecure_http: bool,
}

/// Result of [`publish_host_stream_service`] / [`publish_host_stream_service_with_validator`].
#[derive(Debug, Clone, Serialize)]
pub struct PublishHostStreamOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub service: String,
    pub streams_file: PathBuf,
    #[serde(skip)]
    pub prev_streams_file: Option<LocalStreamsFile>,
    pub shares_seq: u64,
    pub gmk_epoch: u64,
    pub registry_synced: bool,
}

/// Result of [`remove_host_stream_service`].
#[derive(Debug, Clone, Serialize)]
pub struct RemoveHostStreamOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub service: String,
    pub streams_file: PathBuf,
    pub shares_seq: u64,
    pub gmk_epoch: u64,
    pub registry_synced: bool,
}

enum LocalStreamsMutation {
    Upsert { spec: Box<LocalStreamSpec> },
    Remove { service: String },
    Restore { previous: Option<LocalStreamsFile> },
}

fn remove_regular_file_if_exists_strict(path: &Path) -> crate::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            std::fs::remove_file(path)?;
            Ok(())
        }
        Ok(_) => Err(crate::CliError::Config(format!(
            "refusing to remove non-regular/symlink path '{}'",
            path.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn apply_local_streams_mutation(
    streams_path: &Path,
    pen_slug: &str,
    mutation: LocalStreamsMutation,
    validate_streams: &mut dyn FnMut(&LocalStreamsFile) -> anyhow::Result<()>,
) -> crate::Result<(Option<LocalStreamsFile>, Option<LocalStreamsFile>)> {
    let existing = LocalStreamsFile::load_from_file_optional(streams_path)
        .map_err(|e| crate::CliError::Config(e.to_string()))?;
    match mutation {
        LocalStreamsMutation::Upsert { spec } => {
            let mut next_file = existing.clone().unwrap_or_else(LocalStreamsFile::empty);
            next_file.pen_slug = Some(pen_slug.to_owned());
            next_file.upsert_stream(*spec);
            validate_streams(&next_file).map_err(|e| crate::CliError::Config(e.to_string()))?;
            Ok((existing, Some(next_file)))
        }
        LocalStreamsMutation::Remove { service } => {
            let Some(mut file) = existing.clone() else {
                return Err(crate::CliError::Config(format!(
                    "no persistent listener named '{service}' in pen '{pen_slug}'"
                )));
            };
            if !file.remove_stream(&service) {
                return Err(crate::CliError::Config(format!(
                    "no persistent listener named '{service}' in pen '{pen_slug}'"
                )));
            }
            if file.pen_slug.is_none() {
                file.pen_slug = Some(pen_slug.to_owned());
            }
            let next_file = if file.streams.is_empty() {
                None
            } else {
                Some(file)
            };
            Ok((existing, next_file))
        }
        LocalStreamsMutation::Restore { previous } => {
            let next_file = previous.filter(|f| !f.streams.is_empty());
            Ok((existing, next_file))
        }
    }
}

struct PersistHostStreamsResult {
    prev_streams_file: Option<LocalStreamsFile>,
    shares_seq: u64,
    gmk_epoch: u64,
    registry_synced: bool,
}

#[allow(clippy::too_many_arguments)]
async fn sign_save_upload_streams(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    rec: &PenClientRecord,
    sk_host: &Ed25519SecretKey,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    mutation: LocalStreamsMutation,
    shares_path: &Path,
    streams_path: &Path,
    mut validate_streams: impl FnMut(&LocalStreamsFile) -> anyhow::Result<()>,
) -> anyhow::Result<PersistHostStreamsResult> {
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before updating persistent stream listeners",
            rec.pen_slug
        );
    }
    let gmk = load_verified_pen_gmk(keychain, state).with_context(|| {
        format!(
            "pen encryption key is unavailable for pen '{}'; run `hogman sync --pen {}` first",
            rec.pen_slug, rec.pen_slug
        )
    })?;
    let current_gmk_epoch = state.gmk_epoch();
    let group_id = rec.group_id;
    let device_pubkey = rec.device_pubkey;

    let (prev_streams_file, next_seq, registry_synced) = if let Some(client) = client_opt {
        // Phase 1 (read-only under `.state.lock`): validate `streams.json` + merge with
        // `shares.json` and build candidate `SignedHostShares` WITHOUT writing `streams.json`
        // or advancing `local_host_shares_seq` before the registry PUT succeeds (`CC-10`).
        let mut mutation_opt = Some(mutation);
        let (
            expected_gmk_epoch,
            expected_local_seq,
            next_seq,
            prev_streams_file,
            next_streams_file,
            entries,
            signed,
        ) = store.inspect_pen_locked(&group_id, |current_rec, _root_dir| {
            if !matches!(current_rec.status, PenLifecycleStatus::Active) {
                return Err(crate::CliError::Config(format!(
                    "pen '{}' is not active; refusing to update stream services",
                    current_rec.pen_slug
                )));
            }
            if current_rec.owner_epoch == state.owner_epoch()
                && current_gmk_epoch < current_rec.gmk_epoch
            {
                return Err(crate::CliError::Config(format!(
                    "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                    current_gmk_epoch, current_rec.gmk_epoch
                )));
            }
            let expected_gmk_epoch = current_rec.gmk_epoch;
            let expected_local_seq = current_rec.local_host_shares_seq;

            let mut preview_rec = current_rec.clone();
            if preview_rec.gmk_epoch != current_gmk_epoch {
                preview_rec.reset_host_shares_for_new_epoch();
            }
            let prev_seq = {
                let pinned_seq = preview_rec
                    .host_shares_pins
                    .get(&device_pubkey)
                    .filter(|(ep, _)| *ep == current_gmk_epoch)
                    .map_or(0, |(_, s)| *s);
                preview_rec.local_host_shares_seq.max(pinned_seq)
            };
            let next_seq = prev_seq
                .checked_add(1)
                .ok_or_else(|| crate::CliError::Config("shares_seq overflow".to_owned()))?;

            let shares_file = load_local_shares_file_optional(shares_path)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
            let (prev_streams_file, next_streams_file) = apply_local_streams_mutation(
                streams_path,
                &current_rec.pen_slug,
                mutation_opt.take().expect("mutation executed exactly once"),
                &mut validate_streams,
            )?;
            let entries =
                build_merged_host_share_entries(shares_file.as_ref(), next_streams_file.as_ref())
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
            let payload = HostSharesPayload {
                group_id,
                host_pubkey: device_pubkey,
                gmk_epoch: current_gmk_epoch,
                shares_seq: next_seq,
                shares: entries.clone(),
            };
            let signed = encrypt_and_sign_host_shares(&gmk, sk_host, &payload)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;

            Ok((
                expected_gmk_epoch,
                expected_local_seq,
                next_seq,
                prev_streams_file,
                next_streams_file,
                entries,
                signed,
            ))
        })?;

        // Phase 2 (strictly outside `.state.lock`): upload `SignedHostShares` to registry.
        // If this fails, `streams.json` and `local_host_shares_seq` remain completely untouched.
        client.put_host_shares(sk_host, &group_id, &signed).await?;

        // Phase 3 (under `.state.lock`): CAS-verified commit of `streams.json`, monotonic
        // `local_host_shares_seq`, `host_shares_pins`, and `cached_host_shares`.
        // NEVER inserts `HostShareKind::Stream` slugs into `pinned_share_hosts` (`RT-4`).
        let mut next_streams_opt = Some(next_streams_file);
        let mut entries_opt = Some(entries);
        store.mutate_pen_with_log_if_current_and_locked_post_commit(
            &group_id,
            state,
            |updated_rec| {
                if !matches!(updated_rec.status, PenLifecycleStatus::Active) {
                    return Err(crate::CliError::Config(format!(
                        "pen '{}' is not active; refusing to commit stream services",
                        updated_rec.pen_slug
                    )));
                }
                if updated_rec.owner_epoch == state.owner_epoch()
                    && current_gmk_epoch < updated_rec.gmk_epoch
                {
                    return Err(crate::CliError::Config(format!(
                        "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                        current_gmk_epoch, updated_rec.gmk_epoch
                    )));
                }
                let seq_matches = (updated_rec.gmk_epoch == expected_gmk_epoch
                    && updated_rec.local_host_shares_seq == expected_local_seq)
                    || (expected_gmk_epoch < current_gmk_epoch
                        && updated_rec.gmk_epoch == current_gmk_epoch
                        && updated_rec.local_host_shares_seq == 0);
                if !seq_matches {
                    return Err(crate::CliError::Config(format!(
                        "concurrent host shares update detected while uploading stream service to registry (expected epoch={expected_gmk_epoch} seq={expected_local_seq}, found epoch={} seq={}); retry the command",
                        updated_rec.gmk_epoch, updated_rec.local_host_shares_seq
                    )));
                }
                if updated_rec.gmk_epoch != current_gmk_epoch {
                    updated_rec.reset_host_shares_for_new_epoch();
                }
                if state.owner_epoch() > updated_rec.owner_epoch
                    || (state.owner_epoch() == updated_rec.owner_epoch
                        && state.head_seq() >= updated_rec.head_seq)
                {
                    updated_rec.record_verified_authority_head(state);
                    updated_rec.owner_epoch = state.owner_epoch();
                    updated_rec.is_host = state.is_host_active(&device_pubkey);
                }
                updated_rec.gmk_epoch = current_gmk_epoch;
                Ok(())
            },
            |updated_rec, _root_dir| {
                if let Some(maybe_file) = next_streams_opt.take() {
                    match maybe_file {
                        Some(file) if !file.streams.is_empty() => {
                            file.save_to_file(streams_path)
                                .map_err(|e| crate::CliError::Config(e.to_string()))?;
                        }
                        _ => {
                            remove_regular_file_if_exists_strict(streams_path)?;
                        }
                    }
                }
                updated_rec.local_host_shares_seq = updated_rec.local_host_shares_seq.max(next_seq);
                let prev_pin = updated_rec.host_shares_pins.get(&device_pubkey).copied();
                if prev_pin.is_none_or(|p| (current_gmk_epoch, next_seq) >= p)
                    && let Some(entries) = entries_opt.take()
                {
                    updated_rec
                        .host_shares_pins
                        .insert(device_pubkey, (current_gmk_epoch, next_seq));
                    updated_rec
                        .cached_host_shares
                        .insert(device_pubkey, entries);
                }
                updated_rec.reconcile_share_pins_with_state(state);
                Ok(())
            },
        )?;
        (prev_streams_file, next_seq, true)
    } else {
        // Offline mode: atomic single `.state.lock` commit.
        let mut mutation_opt = Some(mutation);
        let (_, (prev_streams_file, next_seq)) = store
            .mutate_pen_with_log_if_current_and_locked_post_commit(
                &group_id,
                state,
                |updated_rec| {
                    if !matches!(updated_rec.status, PenLifecycleStatus::Active) {
                        return Err(crate::CliError::Config(format!(
                            "pen '{}' is not active; refusing to update stream services",
                            updated_rec.pen_slug
                        )));
                    }
                    if updated_rec.owner_epoch == state.owner_epoch()
                        && current_gmk_epoch < updated_rec.gmk_epoch
                    {
                        return Err(crate::CliError::Config(format!(
                            "host shares GMK epoch {} is behind pinned gmk_epoch {}",
                            current_gmk_epoch, updated_rec.gmk_epoch
                        )));
                    }
                    if updated_rec.gmk_epoch != current_gmk_epoch {
                        updated_rec.reset_host_shares_for_new_epoch();
                    }
                    if state.owner_epoch() > updated_rec.owner_epoch
                        || (state.owner_epoch() == updated_rec.owner_epoch
                            && state.head_seq() >= updated_rec.head_seq)
                    {
                        updated_rec.record_verified_authority_head(state);
                        updated_rec.owner_epoch = state.owner_epoch();
                        updated_rec.is_host = state.is_host_active(&device_pubkey);
                    }
                    updated_rec.gmk_epoch = current_gmk_epoch;
                    Ok(())
                },
                |updated_rec, _root_dir| {
                    let prev_seq = {
                        let pinned_seq = updated_rec
                            .host_shares_pins
                            .get(&device_pubkey)
                            .filter(|(ep, _)| *ep == current_gmk_epoch)
                            .map_or(0, |(_, s)| *s);
                        updated_rec.local_host_shares_seq.max(pinned_seq)
                    };
                    let next_seq = prev_seq
                        .checked_add(1)
                        .ok_or_else(|| crate::CliError::Config("shares_seq overflow".to_owned()))?;

                    let shares_file = load_local_shares_file_optional(shares_path)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    let (prev_streams_file, next_streams_file) = apply_local_streams_mutation(
                        streams_path,
                        &updated_rec.pen_slug,
                        mutation_opt.take().expect("mutation executed exactly once"),
                        &mut validate_streams,
                    )?;
                    let entries = build_merged_host_share_entries(
                        shares_file.as_ref(),
                        next_streams_file.as_ref(),
                    )
                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    let payload = HostSharesPayload {
                        group_id,
                        host_pubkey: device_pubkey,
                        gmk_epoch: current_gmk_epoch,
                        shares_seq: next_seq,
                        shares: entries.clone(),
                    };
                    let _signed = encrypt_and_sign_host_shares(&gmk, sk_host, &payload)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;

                    match next_streams_file {
                        Some(file) if !file.streams.is_empty() => {
                            file.save_to_file(streams_path)
                                .map_err(|e| crate::CliError::Config(e.to_string()))?;
                        }
                        _ => {
                            remove_regular_file_if_exists_strict(streams_path)?;
                        }
                    }

                    updated_rec.local_host_shares_seq =
                        updated_rec.local_host_shares_seq.max(next_seq);
                    let prev_pin = updated_rec.host_shares_pins.get(&device_pubkey).copied();
                    if prev_pin.is_none_or(|p| (current_gmk_epoch, next_seq) >= p) {
                        updated_rec
                            .host_shares_pins
                            .insert(device_pubkey, (current_gmk_epoch, next_seq));
                        updated_rec
                            .cached_host_shares
                            .insert(device_pubkey, entries);
                    }
                    updated_rec.reconcile_share_pins_with_state(state);
                    Ok((prev_streams_file, next_seq))
                },
            )?;
        (prev_streams_file, next_seq, false)
    };

    Ok(PersistHostStreamsResult {
        prev_streams_file,
        shares_seq: next_seq,
        gmk_epoch: current_gmk_epoch,
        registry_synced,
    })
}

/// Persists an `ALPN_STREAM` listener in `<state_dir>/pens/<gid>/streams.json` and automatically
/// publishes it as [`HostShareKind::Stream`] inside the host's merged [`hogman_dag::SignedHostShares`]
/// blob using the crash-safe `CC-10` 3-phase upload sequence (`RT-3` v3).
pub async fn publish_host_stream_service_with_validator(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    req: PublishHostStreamRequest,
    validate_streams: impl FnMut(&LocalStreamsFile) -> anyhow::Result<()>,
) -> anyhow::Result<PublishHostStreamOutcome> {
    validate_share_slug(&req.spec.service)?;
    let (rec, sk_host, state, client_opt) = load_verified_host_context(
        store,
        keychain,
        &req.pen_target.pen_slug,
        req.offline,
        req.allow_insecure_http,
    )
    .await?;

    let shares_path = default_shares_file_path(store.root_dir(), &rec.group_id);
    let streams_path = default_streams_file_path(store.root_dir(), &rec.group_id);
    let service = req.spec.service.clone();

    let persisted = sign_save_upload_streams(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        LocalStreamsMutation::Upsert {
            spec: Box::new(req.spec),
        },
        &shares_path,
        &streams_path,
        validate_streams,
    )
    .await?;

    Ok(PublishHostStreamOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        service,
        streams_file: streams_path,
        prev_streams_file: persisted.prev_streams_file,
        shares_seq: persisted.shares_seq,
        gmk_epoch: persisted.gmk_epoch,
        registry_synced: persisted.registry_synced,
    })
}

/// Convenience wrapper around [`publish_host_stream_service_with_validator`] validating against
/// a default `DialGuard` protecting `store.root_dir()`.
pub async fn publish_host_stream_service(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    req: PublishHostStreamRequest,
) -> anyhow::Result<PublishHostStreamOutcome> {
    let state_dir = store.root_dir().to_path_buf();
    let rec = resolve_pen(store, &req.pen_target.pen_slug)?.clone();
    let pen_slug = rec.pen_slug.clone();
    let pen_apex = rec.pen_apex.clone();
    publish_host_stream_service_with_validator(store, keychain, req, move |file| {
        let mut prefixes = vec![state_dir.clone()];
        if let Ok(canon) = std::fs::canonicalize(&state_dir)
            && !prefixes.contains(&canon)
        {
            prefixes.push(canon);
        }
        let dg = hogman_hostd::ssrf::DialGuard::new().with_forbidden_unix_prefixes(prefixes);
        file.to_listener_specs(
            Some(&pen_slug),
            &pen_apex,
            hogman_hostd::ssrf::UpstreamPolicy::default(),
            &dg,
            false,
        )?;
        Ok(())
    })
    .await
}

/// Removes a persistent `ALPN_STREAM` listener from `<state_dir>/pens/<gid>/streams.json` and
/// republishes the host's merged [`hogman_dag::SignedHostShares`] blob (`CC-10` 3-phase upload).
pub async fn remove_host_stream_service(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    pen_target: &PenTarget,
    service: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RemoveHostStreamOutcome> {
    let (rec, sk_host, state, client_opt) = load_verified_host_context(
        store,
        keychain,
        &pen_target.pen_slug,
        offline,
        allow_insecure_http,
    )
    .await?;

    let shares_path = default_shares_file_path(store.root_dir(), &rec.group_id);
    let streams_path = default_streams_file_path(store.root_dir(), &rec.group_id);

    let persisted = sign_save_upload_streams(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        LocalStreamsMutation::Remove {
            service: service.to_owned(),
        },
        &shares_path,
        &streams_path,
        |_| Ok(()),
    )
    .await?;

    Ok(RemoveHostStreamOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        service: service.to_owned(),
        streams_file: streams_path,
        shares_seq: persisted.shares_seq,
        gmk_epoch: persisted.gmk_epoch,
        registry_synced: persisted.registry_synced,
    })
}

/// Restores a prior `streams.json` snapshot and republishes `SignedHostShares` (used when the
/// running daemon rejects a just-persisted `streams.json` due to a live ephemeral race).
pub async fn restore_host_streams_file(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    pen_target: &PenTarget,
    previous: Option<LocalStreamsFile>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<()> {
    let (rec, sk_host, state, client_opt) = load_verified_host_context(
        store,
        keychain,
        &pen_target.pen_slug,
        offline,
        allow_insecure_http,
    )
    .await?;

    let shares_path = default_shares_file_path(store.root_dir(), &rec.group_id);
    let streams_path = default_streams_file_path(store.root_dir(), &rec.group_id);

    let _ = sign_save_upload_streams(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        LocalStreamsMutation::Restore { previous },
        &shares_path,
        &streams_path,
        |_| Ok(()),
    )
    .await?;
    Ok(())
}

/// Computes a deterministic `BLAKE3` content hash over length-prefixed canonical CBOR encodings
/// of `entries` for `(gmk_epoch, content_hash)` auto-republish idempotency (`#6481`, `#6485`).
pub fn compute_host_share_entries_hash(entries: &[HostShareEntry]) -> anyhow::Result<[u8; 32]> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.slug.cmp(&b.slug));
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(sorted.len() as u64).to_be_bytes());
    for entry in &sorted {
        let bytes = entry
            .to_canonical_cbor()
            .map_err(|e| anyhow::anyhow!("failed canonical CBOR encoding host share entry: {e}"))?;
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Prepared, verified, and `sk_device`-signed payload ready for lock-free registry PUT
/// during automatic post-GMK-rotation `SignedHostShares` republish (`#6481`, `#6485`).
pub struct PreparedAutoRepublishHostShares {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub device_pubkey: Ed25519PublicKey,
    pub sk_device: Ed25519SecretKey,
    pub target_registry: url::Url,
    pub proxy_url: Option<url::Url>,
    pub gmk_epoch: u64,
    pub shares_seq: u64,
    pub content_hash: [u8; 32],
    pub entries: Vec<HostShareEntry>,
    pub signed: SignedHostShares,
}

impl std::fmt::Debug for PreparedAutoRepublishHostShares {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedAutoRepublishHostShares")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("gmk_epoch", &self.gmk_epoch)
            .field("shares_seq", &self.shares_seq)
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Result of Stage 1 (disk inspection + fresh validation) for automatic `SignedHostShares` republish.
#[derive(Debug)]
pub enum AutoRepublishHostSharesPlan {
    /// Device is not an active host, pen is frozen/pending-delete/inactive, or local GMK epoch
    /// does not match verified Layer-0 state. Caller MUST clear any pending republish state and stop.
    NotEligible,
    /// Neither `shares.json` nor `streams.json` declares any local entries for this pen.
    NoLocalEntries,
    /// Already published for `(gmk_epoch, content_hash)` (verified via local pin + cached entries).
    AlreadyCurrent {
        gmk_epoch: u64,
        content_hash: [u8; 32],
        entry_count: usize,
    },
    /// Local `shares.json` + `streams.json` validated fresh from disk and signed strictly with
    /// `sk_device` under the verified new-epoch `GMK`; ready for lock-free registry PUT.
    Ready(Box<PreparedAutoRepublishHostShares>),
}

/// Outcome of an automatic `SignedHostShares` republish execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoRepublishHostSharesOutcome {
    NotEligible,
    NoLocalEntries,
    AlreadyCurrent {
        gmk_epoch: u64,
        content_hash: [u8; 32],
        entry_count: usize,
    },
    Republished {
        gmk_epoch: u64,
        shares_seq: u64,
        content_hash: [u8; 32],
        entry_count: usize,
    },
}

/// Re-loads and re-validates local `shares.json` and `streams.json` fresh from disk (re-running
/// SSRF/web target validation, folder confinement, D-92/allow/UDS invariants, cross-plane slug
/// collision, and `HOST_SHARES_MAX_ENTRIES`/`HOST_SHARES_MAX_BYTES` bounds — NEVER replaying a
/// cached blob!).
fn load_and_validate_local_host_entries_fresh(
    state_dir: &Path,
    rec: &PenClientRecord,
    cur_gmk_epoch: u64,
    dial_guard: Option<&hogman_hostd::ssrf::DialGuard>,
) -> anyhow::Result<Option<Vec<HostShareEntry>>> {
    let shares_path = default_shares_file_path(state_dir, &rec.group_id);
    let streams_path = default_streams_file_path(state_dir, &rec.group_id);

    let mut shares_file = load_local_shares_file_optional(&shares_path)?;
    let streams_file = LocalStreamsFile::load_from_file_optional(&streams_path)?;

    let has_shares = shares_file.as_ref().is_some_and(|f| !f.shares.is_empty());
    let has_streams = streams_file.as_ref().is_some_and(|f| !f.streams.is_empty());
    if !has_shares && !has_streams {
        return Ok(None);
    }

    let mut prefixes = vec![state_dir.to_path_buf(), state_dir.join("keys")];
    if let Ok(canon) = std::fs::canonicalize(state_dir)
        && !prefixes.contains(&canon)
    {
        prefixes.push(canon);
    }
    let pen_dir = state_dir.join("pens").join(rec.group_id.to_hex());
    let mut forbidden_roots = prefixes.clone();
    forbidden_roots.push(pen_dir.clone());
    forbidden_roots.push(pen_dir.join("acme"));

    let mut forbidden_ports: Vec<u16> = Vec::new();
    let effective_dial_guard: hogman_hostd::ssrf::DialGuard;
    let dg_ref = if let Some(dg) = dial_guard {
        forbidden_ports.extend(dg.snapshot_forbidden_ports());
        forbidden_roots.extend(dg.forbidden_unix_prefixes().iter().cloned());
        dg
    } else {
        effective_dial_guard =
            hogman_hostd::ssrf::DialGuard::new().with_forbidden_unix_prefixes(prefixes);
        &effective_dial_guard
    };

    if let Some(ref mut sf) = shares_file
        && !sf.shares.is_empty()
    {
        if sf.pen_slug.is_none() {
            sf.pen_slug = Some(rec.pen_slug.clone());
        }
        let policy = TargetValidationPolicy::with_forbidden_self_ports(forbidden_ports)
            .with_forbidden_folder_roots(forbidden_roots);
        let _ = sf.to_share_configs(&rec.pen_apex, &policy)?;
    }

    if let Some(ref stf) = streams_file
        && !stf.streams.is_empty()
    {
        let _ = stf.to_listener_specs(
            Some(&rec.pen_slug),
            &rec.pen_apex,
            hogman_hostd::ssrf::UpstreamPolicy::default(),
            dg_ref,
            false,
        )?;
    }

    let entries = build_merged_host_share_entries(shares_file.as_ref(), streams_file.as_ref())?;
    if entries.is_empty() {
        return Ok(None);
    }
    if entries.len() > HOST_SHARES_MAX_ENTRIES {
        bail!(
            "local shares + listeners count {} exceeds HOST_SHARES_MAX_ENTRIES ({HOST_SHARES_MAX_ENTRIES})",
            entries.len()
        );
    }
    let probe = HostSharesPayload {
        group_id: rec.group_id,
        host_pubkey: rec.device_pubkey,
        gmk_epoch: cur_gmk_epoch,
        shares_seq: 1,
        shares: entries.clone(),
    };
    let encoded_len = probe.to_canonical_cbor()?.len();
    if encoded_len > HOST_SHARES_MAX_BYTES {
        bail!(
            "encoded SignedHostShares payload ({encoded_len} bytes) exceeds HOST_SHARES_MAX_BYTES ({HOST_SHARES_MAX_BYTES} bytes)"
        );
    }

    Ok(Some(entries))
}

/// Stage 1 of automatic post-GMK-rotation `SignedHostShares` republish (`#6481`, `#6485`):
/// - Strictly `&dyn HotKeychainStore` (ZERO `sk_owner` / `OwnerKeyVault` access).
/// - Gates fail-closed on Layer-0 `AuthorityState`: `is_host_active(&own_pk)`, `!is_frozen()`,
///   `!is_pending_delete()`, `rec.status == Active`, and `rec.gmk_epoch == state.gmk_epoch()`.
/// - Verifies the unwrapped `GMK` matches `state.key_commit()` for `state.gmk_epoch()` (never
///   encrypts under an older epoch).
/// - Re-loads and re-validates local `shares.json` + `streams.json` fresh from disk.
/// - Skips with [`AutoRepublishHostSharesPlan::AlreadyCurrent`] if `cached_host_shares[own_pk]`
///   is already pinned at `(cur_gmk_epoch, seq > 0)` with identical entries.
pub fn prepare_auto_republish_local_host_shares(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    state: &AuthorityState,
    registry_override: Option<&url::Url>,
    proxy_override: Option<Option<&url::Url>>,
    allow_insecure_http: bool,
    dial_guard: Option<&hogman_hostd::ssrf::DialGuard>,
) -> anyhow::Result<AutoRepublishHostSharesPlan> {
    let group_id = state.group_id();
    let Some(rec) = store.get_pen(&group_id) else {
        return Ok(AutoRepublishHostSharesPlan::NotEligible);
    };
    let own_pk = rec.device_pubkey;
    if !matches!(rec.status, PenLifecycleStatus::Active)
        || state.is_frozen()
        || state.is_pending_delete()
        || !state.is_host_active(&own_pk)
    {
        return Ok(AutoRepublishHostSharesPlan::NotEligible);
    }

    let cur_gmk_epoch = state.gmk_epoch();
    if cur_gmk_epoch == 0 || rec.gmk_epoch != cur_gmk_epoch {
        return Ok(AutoRepublishHostSharesPlan::NotEligible);
    }

    // Require a cryptographically verified GMK matching `state.key_commit()` for `cur_gmk_epoch`.
    let gmk = match load_verified_pen_gmk(keychain, state) {
        Ok(g) => g,
        Err(_) => return Ok(AutoRepublishHostSharesPlan::NotEligible),
    };

    // Derive `sk_device` strictly from hot master seed (NEVER touches `sk_owner`).
    let master_seed = super::load_master_seed_readonly(keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &group_id);
    if sk_device.public_key() != own_pk {
        bail!("derived local device key does not match pinned device_pubkey");
    }

    let Some(entries) = load_and_validate_local_host_entries_fresh(
        store.root_dir(),
        rec,
        cur_gmk_epoch,
        dial_guard,
    )?
    else {
        return Ok(AutoRepublishHostSharesPlan::NoLocalEntries);
    };

    let content_hash = compute_host_share_entries_hash(&entries)?;
    let pinned_same_epoch_seq = rec
        .host_shares_pins
        .get(&own_pk)
        .filter(|(ep, _)| *ep == cur_gmk_epoch)
        .map_or(0, |(_, s)| *s);
    if pinned_same_epoch_seq > 0 && rec.cached_host_shares.get(&own_pk) == Some(&entries) {
        return Ok(AutoRepublishHostSharesPlan::AlreadyCurrent {
            gmk_epoch: cur_gmk_epoch,
            content_hash,
            entry_count: entries.len(),
        });
    }

    let prev_seq = rec.local_host_shares_seq.max(pinned_same_epoch_seq);
    let next_seq = prev_seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("shares_seq overflow"))?;

    let payload = HostSharesPayload {
        group_id,
        host_pubkey: own_pk,
        gmk_epoch: cur_gmk_epoch,
        shares_seq: next_seq,
        shares: entries.clone(),
    };
    let signed = encrypt_and_sign_host_shares(&gmk, &sk_device, &payload)?;

    let target_registry = registry_override
        .cloned()
        .unwrap_or_else(|| rec.registry_url.clone());
    let proxy_url = match proxy_override {
        Some(explicit) => explicit.cloned(),
        None => crate::config::load_configured_proxy(store.root_dir(), allow_insecure_http)?,
    };

    Ok(AutoRepublishHostSharesPlan::Ready(Box::new(
        PreparedAutoRepublishHostShares {
            group_id,
            pen_slug: rec.pen_slug.clone(),
            device_pubkey: own_pk,
            sk_device,
            target_registry,
            proxy_url,
            gmk_epoch: cur_gmk_epoch,
            shares_seq: next_seq,
            content_hash,
            entries,
            signed,
        },
    )))
}

/// Stage 3 of automatic post-GMK-rotation `SignedHostShares` republish (`#6481`, `#6485`):
/// atomically updates `local_host_shares_seq`, `host_shares_pins[own_pk]`, and
/// `cached_host_shares[own_pk]` under `.state.lock` after registry PUT succeeds, without ever
/// regressing an epoch or overwriting a concurrently committed higher `shares_seq`.
pub fn commit_auto_republish_local_host_shares(
    store: &mut ClientStore,
    state: &AuthorityState,
    prepared: &PreparedAutoRepublishHostShares,
) -> anyhow::Result<AutoRepublishHostSharesOutcome> {
    let group_id = prepared.group_id;
    let own_pk = prepared.device_pubkey;
    let cur_gmk_epoch = prepared.gmk_epoch;
    let next_seq = prepared.shares_seq;
    let entries = prepared.entries.clone();
    let entry_count = entries.len();
    let content_hash = prepared.content_hash;

    let mut committed = false;
    store.mutate_pen_atomic(&group_id, |updated_rec| {
        if !matches!(updated_rec.status, PenLifecycleStatus::Active)
            || updated_rec.gmk_epoch != cur_gmk_epoch
            || !state.is_host_active(&own_pk)
            || state.is_frozen()
            || state.is_pending_delete()
        {
            return Ok(());
        }
        updated_rec.local_host_shares_seq = updated_rec.local_host_shares_seq.max(next_seq);
        let prev_pin = updated_rec.host_shares_pins.get(&own_pk).copied();
        if prev_pin.is_none_or(|p| (cur_gmk_epoch, next_seq) > p) {
            updated_rec
                .host_shares_pins
                .insert(own_pk, (cur_gmk_epoch, next_seq));
            updated_rec
                .cached_host_shares
                .insert(own_pk, entries.clone());
        }
        updated_rec.reconcile_share_pins_with_state(state);
        committed = true;
        Ok(())
    })?;

    if committed {
        Ok(AutoRepublishHostSharesOutcome::Republished {
            gmk_epoch: cur_gmk_epoch,
            shares_seq: next_seq,
            content_hash,
            entry_count,
        })
    } else {
        Ok(AutoRepublishHostSharesOutcome::NotEligible)
    }
}

/// Synchronous immediate (zero-jitter) automatic republish invoked at the end of explicit
/// `hogman sync` when this active host holds unpublished local `shares.json`/`streams.json`
/// for `state.gmk_epoch()` (`#6481`, `#6485`). Strictly uses `&dyn HotKeychainStore` (ZERO `sk_owner`).
pub async fn auto_republish_local_host_shares_for_sync(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    state: &AuthorityState,
    target_registry: &url::Url,
    proxy_url: Option<&url::Url>,
    allow_insecure_http: bool,
) -> anyhow::Result<AutoRepublishHostSharesOutcome> {
    store.reload()?;
    match prepare_auto_republish_local_host_shares(
        store,
        keychain,
        state,
        Some(target_registry),
        Some(proxy_url),
        allow_insecure_http,
        None,
    )? {
        AutoRepublishHostSharesPlan::NotEligible => Ok(AutoRepublishHostSharesOutcome::NotEligible),
        AutoRepublishHostSharesPlan::NoLocalEntries => {
            Ok(AutoRepublishHostSharesOutcome::NoLocalEntries)
        }
        AutoRepublishHostSharesPlan::AlreadyCurrent {
            gmk_epoch,
            content_hash,
            entry_count,
        } => Ok(AutoRepublishHostSharesOutcome::AlreadyCurrent {
            gmk_epoch,
            content_hash,
            entry_count,
        }),
        AutoRepublishHostSharesPlan::Ready(prepared) => {
            let client = RegistryClient::new_with_proxy(
                prepared.target_registry.clone(),
                allow_insecure_http,
                prepared.proxy_url.as_ref(),
            )?;
            client
                .put_host_shares(&prepared.sk_device, &prepared.group_id, &prepared.signed)
                .await?;
            commit_auto_republish_local_host_shares(store, state, &prepared)
        }
    }
}

/// Infers [`PublishShareTarget`] (Web or Folder) from positional `<target>`.
pub fn infer_publish_target(raw_target: &str) -> anyhow::Result<PublishShareTarget> {
    infer_publish_target_inner(raw_target, None)
}

/// Lexically resolves a folder share target against `base_dir` without calling
/// `std::fs::canonicalize` (preserving symlink checks in `validate_folder_target`) and without
/// creating any directories. Rejects interior NUL bytes and any `..` parent directory components
/// fail-closed before joining.
fn resolve_cli_folder_target(raw: &str, base_dir: &Path) -> anyhow::Result<PathBuf> {
    use std::path::Component;

    if raw.contains('\0') {
        bail!(
            "folder target '{}' must not contain NUL bytes",
            hogman_client_core::sanitize_cli_display(raw)
        );
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..")
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "folder target '{}' must not contain '..' parent directory components",
            hogman_client_core::sanitize_cli_display(raw)
        );
    }

    let raw_path = Path::new(raw);
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        base_dir.join(raw_path)
    };

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "folder target '{}' must not contain '..' parent directory components",
                    hogman_client_core::sanitize_cli_display(raw)
                );
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(comp.as_os_str());
            }
        }
    }
    if !normalized.is_absolute() {
        bail!(
            "folder target '{}' could not be resolved to an absolute path",
            hogman_client_core::sanitize_cli_display(raw)
        );
    }
    Ok(normalized)
}

/// Testable variant of [`infer_publish_target`] resolving relative folder paths against `base_dir`.
pub fn infer_publish_target_with_base_dir(
    raw_target: &str,
    base_dir: &Path,
) -> anyhow::Result<PublishShareTarget> {
    infer_publish_target_inner(raw_target, Some(base_dir))
}

fn infer_publish_target_inner(
    raw_target: &str,
    base_dir_override: Option<&Path>,
) -> anyhow::Result<PublishShareTarget> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        bail!("share target must not be empty");
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(PublishShareTarget::Web {
            url: trimmed.to_owned(),
            tls_pin: None,
        });
    }

    // Bare `host:port` web target (e.g. `127.0.0.1:2283`, `[::1]:8080`, `localhost:3000`).
    if is_bare_host_port(trimmed) {
        let normalized_url = format!("http://{trimmed}");
        return Ok(PublishShareTarget::Web {
            url: normalized_url,
            tls_pin: None,
        });
    }

    // Folder share detection (excluding other URL schemes such as `ftp://` or `ws://`).
    let is_url_like = trimmed.contains("://");
    let has_path_sep = trimmed.contains('/') || trimmed.contains('\\');
    let is_dot_ref = trimmed == "." || trimmed == "..";
    if !is_url_like {
        let resolve_base_dir = || -> anyhow::Result<PathBuf> {
            match base_dir_override {
                Some(dir) => Ok(dir.to_path_buf()),
                None => std::env::current_dir().context(
                    "failed determining current working directory to resolve relative folder target",
                ),
            }
        };
        if Path::new(trimmed).is_absolute() || has_path_sep || is_dot_ref {
            let base_dir = if Path::new(trimmed).is_absolute() {
                PathBuf::new()
            } else {
                resolve_base_dir()?
            };
            let resolved = resolve_cli_folder_target(trimmed, &base_dir)?;
            if let Err(err) = std::fs::symlink_metadata(&resolved)
                && err.kind() == std::io::ErrorKind::NotFound
            {
                bail!(
                    "folder '{}' does not exist",
                    hogman_client_core::sanitize_cli_display(trimmed)
                );
            }
            return Ok(PublishShareTarget::Folder {
                root_dir: resolved,
            });
        }

        let base_dir = resolve_base_dir()?;
        let candidate = base_dir.join(trimmed);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            let resolved = resolve_cli_folder_target(trimmed, &base_dir)?;
            return Ok(PublishShareTarget::Folder {
                root_dir: resolved,
            });
        }
    }

    bail!(
        "could not infer share type for target '{}': pass an http(s):// URL, host:port, or existing directory path (for raw TCP/UDP ports or game servers, use `hogman listen`)",
        hogman_client_core::sanitize_cli_display(trimmed)
    )
}

fn is_bare_host_port(s: &str) -> bool {
    if s.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    if let Some((host, port_str)) = s.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok()
    {
        return true;
    }
    false
}

/// Exact locked one-time Certificate-Log visibility notice printed to stderr on a host's
/// first HTTPS (`Web`/`Folder`) share in a pen (`v0.2.15` §3.6, `#6417`/`#6418`/`#6420`).
pub fn format_ct_log_visibility_notice(fqdn: &str) -> String {
    format!(
        "Note: HTTPS share names like {} appear in public certificate logs. Share contents stay encrypted between viewers and your device.",
        hogman_client_core::sanitize_cli_display(fqdn)
    )
}

/// Checks whether a pen had zero existing local HTTPS (`Web`/`Folder`) shares BEFORE a share
/// write and has not yet shown the one-time CT-log notice.
pub fn should_emit_ct_log_notice_before_write(
    store: &ClientStore,
    state_dir: &Path,
    group_id: &GroupId,
) -> bool {
    let Some(rec) = store.get_pen(group_id) else {
        return false;
    };
    if rec.ct_log_notice_shown {
        return false;
    }
    let shares_path = default_shares_file_path(state_dir, group_id);
    let had_https = load_local_shares_file_optional(&shares_path)
        .ok()
        .flatten()
        .is_some_and(|file| {
            file.shares
                .iter()
                .any(|s| matches!(s.kind, LocalShareKind::Web | LocalShareKind::Folder))
        });
    !had_https
}

/// Prints the one-time CT-log notice to stderr (never in `--json` mode) and atomically marks
/// `rec.ct_log_notice_shown = true`.
pub fn emit_ct_log_notice_once(
    store: &mut ClientStore,
    group_id: &GroupId,
    fqdn: &str,
    json: bool,
) {
    if json {
        return;
    }
    eprintln!("{}", format_ct_log_visibility_notice(fqdn));
    let _ = store.mutate_pen_atomic(group_id, |rec| {
        rec.ct_log_notice_shown = true;
        Ok(())
    });
}
