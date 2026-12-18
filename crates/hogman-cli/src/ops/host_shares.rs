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
use crate::state::{ClientStore, KeychainStore, PenClientRecord, canonical_share_scope_key};

use super::cert_status::default_cert_status_path;
use super::local_shares_io::{
    HostdSignalOutcome, load_local_shares_file_optional, save_local_shares_file,
    signal_hostd_sighup,
};
use super::resolve::{PenTarget, resolve_verified_subpen};
use super::server::format_short_device_fingerprint;
use super::share_target_validation::{
    LocalIdentityHeaderConfig, LocalSetCookieGuardMode, LocalShareKind, LocalShareSpec,
    LocalSharesFile, TargetValidationPolicy, is_denied_game_port, validate_folder_target,
    validate_game_port, validate_game_target, validate_web_target,
};
use super::sync_reconstruct::sync_authority_state_from_registry;
use super::{load_or_init_master_seed, load_owner_secret_key, load_verified_pen_gmk, resolve_pen};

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
    pub subpen_slug: Option<String>,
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
    pub subpen_slug: Option<String>,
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

fn extract_port_from_backend_addr(raw: &str) -> Option<u16> {
    if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
        return Some(sock.port());
    }
    raw.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

type ShareOverrideKey = (Option<String>, String);
type HostShareOverrides = (
    BTreeMap<ShareOverrideKey, String>,
    BTreeMap<ShareOverrideKey, u16>,
);

fn collect_existing_host_overrides(rec: &PenClientRecord) -> HostShareOverrides {
    let mut display_overrides = BTreeMap::new();
    let mut port_overrides = BTreeMap::new();
    if let Some(prev_entries) = rec.cached_host_shares.get(&rec.device_pubkey) {
        for prev in prev_entries {
            let k = (prev.subpen_slug.clone(), prev.slug.clone());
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
        let key = (spec.subpen_slug.clone(), spec.slug.clone());
        let display_name = display_overrides.get(&key).cloned();
        let (kind, game_proto, default_port) = match spec.kind {
            LocalShareKind::Web => (HostShareKind::Web, None, None),
            LocalShareKind::Folder => (HostShareKind::Folder, None, None),
            LocalShareKind::Game => {
                let proto_raw = spec.game_proto.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("local game share {:?} missing game_proto", spec.slug)
                })?;
                let proto = GameProtocol::parse_strict(proto_raw)?;
                let default_port = if let Some(&p) = port_overrides.get(&key) {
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
            subpen_slug: spec.subpen_slug.clone(),
            kind,
            display_name,
            game_proto,
            default_port,
        };
        entry.validate()?;
        entries.push(entry);
    }
    entries.sort_by(|a, b| {
        a.subpen_slug
            .cmp(&b.subpen_slug)
            .then_with(|| a.slug.cmp(&b.slug))
    });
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
        let is_owner = load_owner_secret_key(keychain, initial_rec.group_id)
            .ok()
            .is_some_and(|sk| sk.public_key() == state.pk_owner());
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

struct PersistHostSharesResult {
    shares_seq: u64,
    gmk_epoch: u64,
    registry_synced: bool,
    signal: HostdSignalOutcome,
}

#[allow(clippy::too_many_arguments)]
async fn sign_save_upload_and_signal(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    rec: &PenClientRecord,
    sk_host: &Ed25519SecretKey,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    local_file: &LocalSharesFile,
    entries: Vec<HostShareEntry>,
    shares_path: &Path,
    pid_path: &Path,
    pin_scope_key: Option<String>,
) -> anyhow::Result<PersistHostSharesResult> {
    let gmk = load_verified_pen_gmk(keychain, state)?;
    let current_gmk_epoch = state.gmk_epoch();
    store.reload()?;
    let latest_disk = store.get_pen(&rec.group_id).unwrap_or(rec);
    let prev_seq = if latest_disk.gmk_epoch == current_gmk_epoch {
        let pinned_seq = latest_disk
            .host_shares_pins
            .get(&rec.device_pubkey)
            .filter(|(ep, _)| *ep == current_gmk_epoch)
            .map_or(0, |(_, s)| *s);
        latest_disk.local_host_shares_seq.max(pinned_seq)
    } else {
        0
    };
    let next_seq = prev_seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("shares_seq overflow"))?;

    let payload = HostSharesPayload {
        group_id: rec.group_id,
        host_pubkey: rec.device_pubkey,
        gmk_epoch: current_gmk_epoch,
        shares_seq: next_seq,
        shares: entries.clone(),
    };
    let signed = encrypt_and_sign_host_shares(&gmk, sk_host, &payload)?;

    // Save local 0600 shares.json atomically before uploading/signaling.
    save_local_shares_file(shares_path, local_file)?;

    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .put_host_shares(sk_host, &rec.group_id, &signed)
            .await?;
        registry_synced = true;
    }

    let device_pubkey = rec.device_pubkey;
    let persisted_rec = store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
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
        if let Some(scope_key) = pin_scope_key {
            updated_rec
                .pinned_share_hosts
                .entry(scope_key)
                .or_insert(device_pubkey);
        }
        Ok(())
    })?;
    if state.owner_epoch() > persisted_rec.owner_epoch
        || (state.owner_epoch() == persisted_rec.owner_epoch
            && state.head_seq() >= persisted_rec.head_seq)
    {
        store.save_pen_authority_log(state)?;
    }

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

    let (subpen_id, scope_salt) = match &req.pen_target.subpen_slug {
        Some(sp_slug) => {
            let dir = rec.directory.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "pen '{}' has no decrypted directory cached locally; run `hogman sync` first",
                    rec.pen_slug
                )
            })?;
            let (sp_id, salt, _) = resolve_verified_subpen(&state, dir, sp_slug)?;
            (Some(sp_id), Some(salt))
        }
        None => (None, None),
    };

    let label = ShareLabel::new(
        &req.slug,
        req.pen_target.subpen_slug.as_deref(),
        &rec.pen_slug,
    )?;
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
        } => {
            let parsed_url = validate_web_target(&url, &policy)?;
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
                    subpen_slug: req.pen_target.subpen_slug.clone(),
                    subpen_id,
                    scope_salt,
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
                    identity_headers: LocalIdentityHeaderConfig::default(),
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
                    subpen_slug: req.pen_target.subpen_slug.clone(),
                    subpen_id,
                    scope_salt,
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
                    subpen_slug: req.pen_target.subpen_slug.clone(),
                    subpen_id,
                    scope_salt,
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

    let mut local_file = load_local_shares_file_optional(&shares_path)?
        .unwrap_or_else(|| LocalSharesFile::empty(Some(rec.pen_slug.clone())));
    if local_file.pen_slug.is_none() {
        local_file.pen_slug = Some(rec.pen_slug.clone());
    }
    local_file.upsert_share(spec);

    let (mut display_overrides, mut port_overrides) = collect_existing_host_overrides(&rec);
    let this_key = (req.pen_target.subpen_slug.clone(), req.slug.clone());
    match req.display_name {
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

    let entries =
        build_host_share_entries_from_file(&local_file, &display_overrides, &port_overrides)?;
    let scope_key = canonical_share_scope_key(req.pen_target.subpen_slug.as_deref(), &req.slug);
    let persisted = sign_save_upload_and_signal(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        &local_file,
        entries,
        &shares_path,
        &pid_path,
        Some(scope_key),
    )
    .await?;

    Ok(PublishHostShareOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_slug: req.pen_target.subpen_slug,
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

    let label = ShareLabel::new(slug, pen_target.subpen_slug.as_deref(), &rec.pen_slug)?;
    let fqdn = label.to_fqdn(&rec.pen_apex)?;
    let shares_path = shares_file_override
        .unwrap_or_else(|| default_shares_file_path(store.root_dir(), &rec.group_id));
    let pid_path = pid_file_override.unwrap_or_else(|| default_hostd_pid_path(&shares_path));

    let mut local_file = load_local_shares_file_optional(&shares_path)?.ok_or_else(|| {
        anyhow::anyhow!("no local shares file found at {}", shares_path.display())
    })?;
    if !local_file.remove_share(slug, pen_target.subpen_slug.as_deref()) {
        bail!(
            "share '{}' (subpen={:?}) not found in {}",
            slug,
            pen_target.subpen_slug,
            shares_path.display()
        );
    }

    let (display_overrides, port_overrides) = collect_existing_host_overrides(&rec);
    let entries =
        build_host_share_entries_from_file(&local_file, &display_overrides, &port_overrides)?;
    let persisted = sign_save_upload_and_signal(
        store,
        keychain,
        &rec,
        &sk_host,
        &state,
        client_opt.as_ref(),
        &local_file,
        entries,
        &shares_path,
        &pid_path,
        None,
    )
    .await?;

    Ok(RemoveHostShareOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_slug: pen_target.subpen_slug.clone(),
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
