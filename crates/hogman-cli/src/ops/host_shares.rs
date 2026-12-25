//! 1-command host share publishing (`hogman share` / `unshare`), writing `0600` local
//! `shares.json`, signing & encrypting [`hogman_dag::SignedHostShares`] under the pen `GMK`,
//! uploading to `hogman-registry`, and signaling local `hogman-hostd` via `SIGHUP`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::Serialize;

use hogman_dag::names::{ShareLabel, validate_share_slug};
use hogman_dag::{
    AuthorityState, Ed25519SecretKey, GameProtocol, GroupId, HOST_SHARES_MIN_GAME_PORT,
    HostShareEntry, HostShareKind, HostSharesPayload, derive_pen_transport_key,
    encrypt_and_sign_host_shares, format_device_name_for_render, sanitize_device_name_for_render,
    validate_directory_display_str,
};

use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, KeychainStore, PenClientRecord, PenLifecycleStatus, canonical_share_scope_key,
};

use super::cert_status::default_cert_status_path;
use super::local_shares_io::{
    HostdSignalOutcome, load_local_shares_file_optional, save_local_shares_file,
    signal_hostd_sighup,
};
use super::resolve::PenTarget;
use super::server::format_short_device_fingerprint;
use super::share_target_validation::{
    LocalIdentityHeaderConfig, LocalSetCookieGuardMode, LocalShareKind, LocalShareSpec,
    LocalSharesFile, TargetValidationPolicy, is_denied_game_port, validate_folder_target,
    validate_game_port, validate_game_target, validate_web_target,
};
use super::sync_reconstruct::sync_authority_state_from_registry;
use super::{
    load_or_init_master_seed, load_owner_secret_key_opt, load_verified_pen_gmk, resolve_pen,
};

/// Default local `0600` `shares.json` path for a pen on this host.
pub fn default_shares_file_path(state_dir: &Path, group_id: &GroupId) -> PathBuf {
    state_dir
        .join("pens")
        .join(group_id.to_hex())
        .join("shares.json")
}

/// Default local `0600` `hostd.pid` path paired with `shares_file`.
pub fn default_hostd_pid_path(shares_file: &Path) -> PathBuf {
    shares_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("hostd.pid")
}

/// Target specification for 1-command `hogman share` publishing.
#[derive(Debug, Clone)]
pub enum PublishShareTarget {
    Web {
        url: String,
        upstream_host: Option<String>,
        upstream_ca_pem: Option<PathBuf>,
        upstream_cert_sha256: Option<String>,
        upstream_server_name: Option<String>,
        identity_headers: bool,
        allow_lan_identity_headers: bool,
    },
    Folder {
        root_dir: PathBuf,
        allow_directory_listing: bool,
        download_only: bool,
        trusted_site: bool,
    },
    Game {
        proto: GameProtocol,
        backend_addr: String,
        default_port: Option<u16>,
    },
}

/// Validates `--identity-headers` / `--allow-lan-identity-headers` against a parsed web/Unix URL
/// fail-closed:
/// - Rejects `--allow-lan-identity-headers` when `--identity-headers` is not set.
/// - Permits `unix://` local sockets and loopback HTTP/HTTPS hosts (`is_configured_loopback_host`).
/// - Rejects non-loopback HTTP/HTTPS hosts unless `allow_lan_identity_headers == true`.
pub fn validate_identity_headers_for_web_url(
    parsed_url: &url::Url,
    identity_headers: bool,
    allow_lan_identity_headers: bool,
) -> anyhow::Result<()> {
    if allow_lan_identity_headers && !identity_headers {
        bail!("--allow-lan-identity-headers requires --identity-headers");
    }
    if !identity_headers {
        return Ok(());
    }
    if parsed_url.scheme().eq_ignore_ascii_case("unix") {
        return Ok(());
    }
    let host = parsed_url.host_str().ok_or_else(|| {
        anyhow::anyhow!("web share target URL is missing a host; refusing --identity-headers")
    })?;
    if !hogman_hostd::ssrf::is_configured_loopback_host(host) && !allow_lan_identity_headers {
        bail!(
            "--identity-headers is restricted to loopback (127.0.0.1, ::1, localhost) or Unix socket upstreams by default; target host '{}' is non-loopback (pass --allow-lan-identity-headers explicitly to permit LAN identity header forwarding)",
            host
        );
    }
    Ok(())
}

/// Validates `--identity-headers` / `--allow-lan-identity-headers` against a resolved
/// [`hogman_hostd::config::UpstreamTarget`] fail-closed.
pub fn validate_identity_headers_for_upstream(
    target: &hogman_hostd::config::UpstreamTarget,
    identity_headers: bool,
    allow_lan_identity_headers: bool,
) -> anyhow::Result<()> {
    if allow_lan_identity_headers && !identity_headers {
        bail!("--allow-lan-identity-headers requires --identity-headers");
    }
    if !identity_headers {
        return Ok(());
    }
    match target {
        hogman_hostd::config::UpstreamTarget::Http { url, .. }
        | hogman_hostd::config::UpstreamTarget::Https { url, .. } => {
            validate_identity_headers_for_web_url(url, true, allow_lan_identity_headers)
        }
        hogman_hostd::config::UpstreamTarget::UnixSocket { .. } => Ok(()),
        hogman_hostd::config::UpstreamTarget::StaticFolder { .. } => {
            bail!("--identity-headers is only valid for web (HTTP/HTTPS) shares, not folder shares")
        }
        hogman_hostd::config::UpstreamTarget::Game { .. } => {
            bail!("--identity-headers is only valid for web (HTTP/HTTPS) shares, not game shares")
        }
    }
}

/// Request parameters for [`publish_host_share`].
#[derive(Debug, Clone)]
pub struct PublishHostShareRequest {
    pub pen_target: PenTarget,
    pub slug: String,
    pub target: PublishShareTarget,
    pub display_name: Option<String>,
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

pub(crate) fn extract_port_from_backend_addr(raw: &str) -> Option<u16> {
    if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
        return Some(sock.port());
    }
    let (host, port_str) = raw.split_once(':')?;
    if !port_str.contains(':')
        && host.eq_ignore_ascii_case("localhost")
        && !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return port_str.parse::<u16>().ok();
    }
    None
}

type ShareOverrideKey = String;
type HostShareOverrides = (
    BTreeMap<ShareOverrideKey, String>,
    BTreeMap<ShareOverrideKey, u16>,
);

fn collect_existing_host_overrides(rec: &PenClientRecord) -> HostShareOverrides {
    let mut display_overrides = BTreeMap::new();
    let mut port_overrides = BTreeMap::new();
    if let Some(prev_entries) = rec.cached_host_shares.get(&rec.device_pubkey) {
        for prev in prev_entries {
            let k = prev.slug.clone();
            if let Some(ref dn) = prev.display_name {
                display_overrides.insert(k.clone(), dn.clone());
            }
            if let Some(p) = prev.default_port {
                port_overrides.insert(k, p);
            }
        }
    }
    (display_overrides, port_overrides)
}

fn build_host_share_entries_from_file(
    file: &LocalSharesFile,
    display_overrides: &BTreeMap<ShareOverrideKey, String>,
    port_overrides: &BTreeMap<ShareOverrideKey, u16>,
) -> anyhow::Result<Vec<HostShareEntry>> {
    let mut entries = Vec::with_capacity(file.shares.len());
    for spec in &file.shares {
        let key = &spec.slug;
        let display_name = display_overrides.get(key).cloned();
        let (kind, game_proto, default_port) = match spec.kind {
            LocalShareKind::Web => (HostShareKind::Web, None, None),
            LocalShareKind::Folder => (HostShareKind::Folder, None, None),
            LocalShareKind::Game => {
                let proto_raw = spec.game_proto.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("local game share {:?} missing game_proto", spec.slug)
                })?;
                let proto = GameProtocol::parse_strict(proto_raw)?;
                let default_port = if let Some(&p) = port_overrides.get(key) {
                    validate_game_port(p)?;
                    Some(p)
                } else if let Some(ref addr_str) = spec.backend_addr {
                    extract_port_from_backend_addr(addr_str)
                        .filter(|&p| p >= HOST_SHARES_MIN_GAME_PORT && !is_denied_game_port(p))
                } else {
                    None
                };
                (HostShareKind::Game, Some(proto), default_port)
            }
        };
        let entry = HostShareEntry {
            slug: spec.slug.clone(),
            kind,
            display_name,
            game_proto,
            default_port,
        };
        entry.validate()?;
        entries.push(entry);
    }
    entries.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(entries)
}

async fn load_verified_host_context(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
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
            "pen '{}' is Quarantined; recover ownership first",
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
            "pen '{}' is frozen pending RotateOwner",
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
        let is_owner = match load_owner_secret_key_opt(keychain, initial_rec.group_id) {
            Ok(Some(sk)) => sk.public_key() == state.pk_owner(),
            Ok(None) => false,
            Err(err) => {
                tracing::warn!(
                    group_id = %initial_rec.group_id.to_hex(),
                    %err,
                    "failed loading owner signing key while formatting host enable hint"
                );
                false
            }
        };
        if is_owner {
            bail!(
                "Hosting is not enabled on this computer ({device_display}). Run: hogman server enable {handle_display} {device_display}"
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
        display_name: Option<String>,
        explicit_game_port: Option<u16>,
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
    display_overrides: &mut BTreeMap<String, String>,
    port_overrides: &mut BTreeMap<String, u16>,
) -> crate::Result<LocalSharesFile> {
    match mutation {
        LocalSharesMutation::Upsert {
            pen_slug,
            spec,
            display_name,
            explicit_game_port,
        } => {
            let this_key = spec.slug.clone();
            let mut file = load_local_shares_file_optional(shares_path)
                .map_err(|e| crate::CliError::Config(e.to_string()))?
                .unwrap_or_else(|| LocalSharesFile::empty(Some(pen_slug.clone())));
            if file.pen_slug.is_none() {
                file.pen_slug = Some(pen_slug);
            }
            file.upsert_share(*spec);
            match display_name {
                Some(dn) => {
                    display_overrides.insert(this_key.clone(), dn);
                }
                None => {
                    display_overrides.remove(&this_key);
                }
            }
            if let Some(p) = explicit_game_port {
                port_overrides.insert(this_key, p);
            }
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
    keychain: &dyn KeychainStore,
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
            .inspect_pen_locked(&group_id, |current_rec, _root_dir| {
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

                let (mut display_overrides, mut port_overrides) =
                    collect_existing_host_overrides(&preview_rec);
                let local_file = apply_local_shares_mutation(
                    shares_path,
                    mutation_opt.take().expect("mutation executed exactly once"),
                    &mut display_overrides,
                    &mut port_overrides,
                )?;
                let entries = build_host_share_entries_from_file(
                    &local_file,
                    &display_overrides,
                    &port_overrides,
                )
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

                let (mut display_overrides, mut port_overrides) =
                    collect_existing_host_overrides(updated_rec);
                let local_file = apply_local_shares_mutation(
                    shares_path,
                    mutation_opt.take().expect("mutation executed exactly once"),
                    &mut display_overrides,
                    &mut port_overrides,
                )?;
                let entries = build_host_share_entries_from_file(
                    &local_file,
                    &display_overrides,
                    &port_overrides,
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

    let signal = signal_hostd_sighup(pid_path)?;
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
    keychain: &dyn KeychainStore,
    req: PublishHostShareRequest,
) -> anyhow::Result<PublishHostShareOutcome> {
    validate_share_slug(&req.slug)?;
    if let Some(ref dn) = req.display_name {
        validate_directory_display_str("host_share.display_name", dn)?;
    }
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

    let (spec, share_kind, explicit_game_port) = match req.target {
        PublishShareTarget::Web {
            url,
            upstream_host,
            upstream_ca_pem,
            upstream_cert_sha256,
            upstream_server_name,
            identity_headers,
            allow_lan_identity_headers,
        } => {
            let parsed_url = validate_web_target(&url, &policy)?;
            validate_identity_headers_for_web_url(
                &parsed_url,
                identity_headers,
                allow_lan_identity_headers,
            )?;
            if parsed_url.scheme() == "http"
                && (upstream_ca_pem.is_some()
                    || upstream_cert_sha256.is_some()
                    || upstream_server_name.is_some())
            {
                bail!("http:// web share must not set HTTPS-only TLS CA/pinning fields");
            }
            (
                LocalShareSpec {
                    slug: req.slug.clone(),
                    fqdn: Some(fqdn.clone()),
                    kind: LocalShareKind::Web,
                    upstream_url: Some(parsed_url.to_string()),
                    upstream_host,
                    upstream_ca_pem,
                    upstream_cert_sha256,
                    upstream_server_name,
                    root_dir: None,
                    allow_directory_listing: false,
                    download_only: false,
                    trusted_site: false,
                    game_proto: None,
                    backend_addr: None,
                    identity_headers: LocalIdentityHeaderConfig {
                        enabled: identity_headers,
                    },
                    set_cookie_guard: LocalSetCookieGuardMode::Strip,
                },
                HostShareKind::Web,
                None,
            )
        }
        PublishShareTarget::Folder {
            root_dir,
            allow_directory_listing,
            download_only,
            trusted_site,
        } => {
            if download_only && trusted_site {
                bail!("folder share cannot enable both download_only and trusted_site");
            }
            let validated_dir = validate_folder_target(&root_dir, &policy)?;
            (
                LocalShareSpec {
                    slug: req.slug.clone(),
                    fqdn: Some(fqdn.clone()),
                    kind: LocalShareKind::Folder,
                    upstream_url: None,
                    upstream_host: None,
                    upstream_ca_pem: None,
                    upstream_cert_sha256: None,
                    upstream_server_name: None,
                    root_dir: Some(validated_dir),
                    allow_directory_listing,
                    download_only,
                    trusted_site,
                    game_proto: None,
                    backend_addr: None,
                    identity_headers: LocalIdentityHeaderConfig::default(),
                    set_cookie_guard: LocalSetCookieGuardMode::Strip,
                },
                HostShareKind::Folder,
                None,
            )
        }
        PublishShareTarget::Game {
            proto,
            backend_addr,
            default_port,
        } => {
            let (validated_proto, validated_addr) =
                validate_game_target(proto, &backend_addr, &policy)?;
            let advertised_port = match default_port {
                Some(p) => {
                    validate_game_port(p)?;
                    p
                }
                None => validated_addr.port(),
            };
            (
                LocalShareSpec {
                    slug: req.slug.clone(),
                    fqdn: Some(fqdn.clone()),
                    kind: LocalShareKind::Game,
                    upstream_url: None,
                    upstream_host: None,
                    upstream_ca_pem: None,
                    upstream_cert_sha256: None,
                    upstream_server_name: None,
                    root_dir: None,
                    allow_directory_listing: false,
                    download_only: false,
                    trusted_site: false,
                    game_proto: Some(validated_proto.as_str().to_owned()),
                    backend_addr: Some(validated_addr.to_string()),
                    identity_headers: LocalIdentityHeaderConfig::default(),
                    set_cookie_guard: LocalSetCookieGuardMode::Strip,
                },
                HostShareKind::Game,
                Some(advertised_port),
            )
        }
    };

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
            display_name: req.display_name,
            explicit_game_port,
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
    keychain: &dyn KeychainStore,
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
