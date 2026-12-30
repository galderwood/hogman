//! `hogman-hostd` configuration and `0600` secret key file initialization (`init_hostd_config`).

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::Serialize;
use tracing::warn;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{
    AuthorityState, Ed25519PublicKey, EntryHash, GroupId, PenSlugBinding, SignupAdmissionVoucher,
    derive_pen_transport_key, sign_pen_slug_binding,
};

use crate::CliError;
use crate::state::{
    ClientStore, KeychainStore, OwnerKeyAccess, PenClientRecord, PenLifecycleStatus,
    load_authority_state_from_file_with_pin, validate_control_plane_url,
};

use super::host_shares::{default_hostd_pid_path, default_shares_file_path};
use super::{default_streams_file_path, load_master_seed_readonly, resolve_pen};

/// Default ACME DNS-01 `ns1` (`challenge-dns`) HTTPS endpoint (`https://acme.hogman.network`
/// in prod; `https://acme.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_ACME_NS1_URL: &str = "https://acme.hogman.network";
/// Default ACME DNS-01 `ns1` (`challenge-dns`) HTTPS endpoint (`hogman-v2-dev` under
/// `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_ACME_NS1_URL: &str = crate::dev_guard::DEV_DEFAULT_ACME_NS1_URL;

/// Returns `true` when `registry_url` points at the default Hogman registry for this build
/// (`https://registry.hogman.network` in prod; `https://registry.dev.hogman-test.jp.net` under
/// `--features dev-client`).
pub fn is_default_prod_registry(registry_url: &Url) -> bool {
    #[cfg(not(feature = "dev-client"))]
    const EXPECTED_HOST: &str = "registry.hogman.network";
    #[cfg(feature = "dev-client")]
    const EXPECTED_HOST: &str = "registry.dev.hogman-test.jp.net";

    registry_url.scheme() == "https"
        && registry_url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(EXPECTED_HOST))
        && registry_url.port().is_none()
}

/// Resolves the default ACME `ns1` URL for `hogman hostd init-config` when `--acme-ns1` is omitted
/// and `--no-acme` is `false`: defaults to [`DEFAULT_ACME_NS1_URL`] for HTTPS registries unless
/// `allow_insecure_http` is active (preventing local HTTP test harnesses from hitting production).
pub fn default_acme_ns1_for_init_config(
    registry_url: &Url,
    allow_insecure_http: bool,
) -> Option<Url> {
    if !allow_insecure_http && registry_url.scheme() == "https" {
        Url::parse(DEFAULT_ACME_NS1_URL).ok()
    } else {
        None
    }
}

/// Resolves the default ACME `ns1` URL used during automatic `hostd.json` initialization on
/// server approval sync: uses [`DEFAULT_ACME_NS1_URL`] only for the default production registry,
/// keeping custom/HTTP test registries ACME-free unless configured explicitly.
pub fn default_acme_ns1_for_auto_init(
    registry_url: &Url,
    allow_insecure_http: bool,
) -> Option<Url> {
    if !allow_insecure_http && is_default_prod_registry(registry_url) {
        Url::parse(DEFAULT_ACME_NS1_URL).ok()
    } else {
        None
    }
}

/// Parameters for generating a ready-to-run `0600` `hostd.key` and `hostd.json`.
#[derive(Debug, Clone)]
pub struct InitHostdConfigRequest {
    pub pen: String,
    pub out_path: PathBuf,
    pub key_out_path: PathBuf,
    pub acme_ns1: Option<Url>,
    pub acme_dir: Option<Url>,
    pub acme_storage_dir: Option<PathBuf>,
    pub acme_contact: Option<String>,
    pub bind_addrs: Vec<SocketAddr>,
    pub allow_insecure_http: bool,
    pub force: bool,
}

/// Summary returned by [`init_hostd_config`] (strictly free of private key material).
#[derive(Debug, Clone, Serialize)]
pub struct InitHostdConfigOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    pub host_pubkey: Ed25519PublicKey,
    pub pinned_genesis_hash: EntryHash,
    pub pinned_pk_owner: Ed25519PublicKey,
    pub min_owner_epoch: u64,
    pub config_path: PathBuf,
    pub key_path: PathBuf,
    pub authority_log_path: PathBuf,
    pub host_active_verified: bool,
    pub acme_enabled: bool,
}

#[derive(Serialize)]
struct HostdRegistryWatchJson {
    registry_url: Url,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    allow_insecure_http: bool,
}

#[derive(Serialize)]
struct HostdAcmeJson {
    ns1_url: Url,
    #[serde(skip_serializing_if = "Option::is_none")]
    directory_url: Option<Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    contact_email: Option<String>,
}

#[derive(Serialize)]
struct HostdConfigJson {
    group_id: GroupId,
    pen_apex: String,
    host_secret_key_file: PathBuf,
    pinned_genesis_hash: EntryHash,
    pinned_pk_owner: Ed25519PublicKey,
    min_owner_epoch: u64,
    allowed_relay_urls: Vec<Url>,
    allow_relay_disabled: bool,
    allow_insecure_http: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bind_addrs: Vec<SocketAddr>,
    authority_log_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_storage_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme: Option<HostdAcmeJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pen_slug_binding: Option<PenSlugBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admission_voucher: Option<SignupAdmissionVoucher>,
    registry_watch: HostdRegistryWatchJson,
    shares: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shares_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    streams_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid_file: Option<PathBuf>,
}

/// Writes an enrolled host device's `0600` `hostd.key` and `hostd.json` while the caller ALREADY
/// holds an exclusive lock on `<root_dir>/.state.lock`, updating `rec.hostd_config_path` and
/// `rec.pen_slug_binding` directly in place.
///
/// NEVER calls any `ClientStore` method that acquires `.state.lock` and NEVER generates a new
/// device transport master seed.
pub(crate) fn init_hostd_config_locked(
    root_dir: &Path,
    rec: &mut PenClientRecord,
    local_state_override: Option<&AuthorityState>,
    keychain: &dyn KeychainStore,
    req: InitHostdConfigRequest,
) -> anyhow::Result<InitHostdConfigOutcome> {
    if rec.is_quarantined() {
        bail!(
            "pen '{}' is quarantined; run `hogman recover --pen {}` to recover ownership before generating hostd config",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if rec.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before generating hostd config",
            rec.pen_slug
        );
    }
    if matches!(rec.status, PenLifecycleStatus::Frozen { .. }) {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase before generating hostd config",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    validate_control_plane_url("registry", &rec.registry_url, req.allow_insecure_http)?;
    crate::dev_guard::reject_prod_domain_in_dev_client("pen_apex", &rec.pen_apex)?;
    for relay in &rec.allowed_relay_urls {
        validate_control_plane_url("relay", relay, req.allow_insecure_http)?;
    }

    let acme_block = match req.acme_ns1 {
        Some(ns1_url) => {
            validate_control_plane_url("acme.ns1_url", &ns1_url, req.allow_insecure_http)?;
            if let Some(ref dir_url) = req.acme_dir {
                validate_control_plane_url("acme.directory_url", dir_url, req.allow_insecure_http)?;
            }
            if let Some(ref contact) = req.acme_contact {
                validate_contact_mailto_basic(contact)?;
            }
            Some(HostdAcmeJson {
                ns1_url,
                directory_url: req.acme_dir,
                contact_email: req.acme_contact,
            })
        }
        None => {
            if req.acme_dir.is_some() || req.acme_contact.is_some() {
                bail!("--acme-ns1 is required when configuring --acme-dir or --acme-contact");
            }
            None
        }
    };

    let master_seed = load_master_seed_readonly(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            rec.device_pubkey.to_hex()
        );
    }

    let loaded_state: Option<AuthorityState> = match local_state_override {
        Some(_) => None,
        None => {
            let log_path = root_dir
                .join("logs")
                .join(format!("{}.json", rec.group_id.to_hex()));
            if log_path.exists() {
                let st = load_authority_state_from_file_with_pin(
                    &log_path,
                    &rec.genesis_hash,
                    &rec.genesis_pk_owner,
                    rec.min_owner_epoch.max(1),
                )?;
                rec.verify_authority_state(&st)?;
                Some(st)
            } else {
                None
            }
        }
    };
    let local_state: Option<&AuthorityState> = local_state_override.or(loaded_state.as_ref());
    let host_active_verified = local_state.is_some_and(|st| st.is_host_active(&rec.device_pubkey));

    if !host_active_verified {
        if !req.force {
            bail!(
                "device {} is not yet verified as an active host (is_host=true) in local pen state for '{}'; run `hogman sync --pen {}` after joining with `--server` and owner approval, or pass --force",
                rec.device_pubkey.to_hex(),
                rec.pen_slug,
                rec.pen_slug
            );
        }
        warn!(
            group_id = %rec.group_id.to_hex(),
            device_pubkey = %rec.device_pubkey.to_hex(),
            "device is not yet confirmed active host in local Layer-0 authority log; proceeding due to --force"
        );
    }

    // Write 64-hex seed to hostd.key with strict 0600 atomic write (never printed to stdout).
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(sk_transport.as_bytes())));
    atomic_write_0600(&req.key_out_path, key_hex.as_bytes())?;
    let resolved_key_path = std::fs::canonicalize(&req.key_out_path).unwrap_or(req.key_out_path);

    let canonical_state_dir =
        std::fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());
    let authority_log_raw = canonical_state_dir
        .join("logs")
        .join(format!("{}.json", rec.group_id.to_hex()));
    let authority_log_path = std::fs::canonicalize(&authority_log_raw).unwrap_or(authority_log_raw);

    let acme_storage_dir = match (req.acme_storage_dir, acme_block.is_some()) {
        (Some(dir), _) => Some(dir),
        (None, true) => {
            let base = req
                .out_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Some(base.join("acme"))
        }
        (None, false) => None,
    };

    let any_http = rec.registry_url.scheme() == "http"
        || rec.allowed_relay_urls.iter().any(|u| u.scheme() == "http")
        || acme_block.as_ref().is_some_and(|a| {
            a.ns1_url.scheme() == "http"
                || a.directory_url
                    .as_ref()
                    .is_some_and(|d| d.scheme() == "http")
        });
    let effective_allow_insecure_http = req.allow_insecure_http && any_http;
    let min_owner_epoch = rec.min_owner_epoch.max(rec.owner_epoch).max(1);

    let shares_file_path = default_shares_file_path(&canonical_state_dir, &rec.group_id);
    let streams_file_path = default_streams_file_path(&canonical_state_dir, &rec.group_id);
    let pid_file_path = default_hostd_pid_path(&shares_file_path);

    let mut pen_slug_binding = rec.pen_slug_binding.clone().or_else(|| {
        rec.directory
            .as_ref()
            .and_then(|d| d.pen_slug_binding.clone())
    });
    if let Some(st) = local_state {
        let valid_for_state = pen_slug_binding
            .as_ref()
            .is_some_and(|b| st.verify_pen_slug_binding(b).is_ok());
        if !valid_for_state {
            pen_slug_binding = None;
            match keychain.try_load_unattended(rec.group_id) {
                Ok(OwnerKeyAccess::Unlocked(keys))
                    if keys.sk_owner.public_key() == st.pk_owner() =>
                {
                    if let Ok(fresh) = sign_pen_slug_binding(
                        &keys.sk_owner,
                        rec.group_id,
                        st.owner_epoch(),
                        &rec.pen_slug,
                    ) {
                        pen_slug_binding = Some(fresh);
                    }
                }
                Ok(OwnerKeyAccess::Locked(_)) => {
                    warn!(
                        group_id = %rec.group_id.to_hex(),
                        pen = %rec.pen_slug,
                        "owner key vault is locked; skipping unattended PenSlugBinding re-sign during hostd init-config"
                    );
                }
                Ok(OwnerKeyAccess::Absent | OwnerKeyAccess::Unlocked(_)) => {}
                Err(err) => {
                    warn!(
                        group_id = %rec.group_id.to_hex(),
                        pen = %rec.pen_slug,
                        %err,
                        "failed loading owner key for PenSlugBinding re-sign during hostd init-config"
                    );
                }
            }
        }
    }

    let admission_voucher = match rec.admission_voucher {
        Some(ref v) => {
            v.validate().map_err(|err| {
                anyhow::anyhow!(
                    "stored admission_voucher for pen '{}' failed validation: {err}",
                    rec.pen_slug
                )
            })?;
            if v.group_id != rec.group_id.to_hex() || v.pen_slug != rec.pen_slug {
                bail!(
                    "stored admission_voucher (group_id={}, pen_slug={:?}) does not match pen '{}' ({})",
                    v.group_id,
                    v.pen_slug,
                    rec.pen_slug,
                    rec.group_id.to_hex()
                );
            }
            Some(v.clone())
        }
        None => None,
    };

    let cfg = HostdConfigJson {
        group_id: rec.group_id,
        pen_apex: rec.pen_apex.clone(),
        host_secret_key_file: resolved_key_path.clone(),
        pinned_genesis_hash: rec.genesis_hash,
        pinned_pk_owner: rec.genesis_pk_owner,
        min_owner_epoch,
        allow_relay_disabled: rec.allowed_relay_urls.is_empty(),
        allowed_relay_urls: rec.allowed_relay_urls.clone(),
        allow_insecure_http: effective_allow_insecure_http,
        bind_addrs: req.bind_addrs,
        authority_log_path: authority_log_path.clone(),
        acme_storage_dir,
        acme: acme_block,
        pen_slug_binding: pen_slug_binding.clone(),
        admission_voucher,
        registry_watch: HostdRegistryWatchJson {
            registry_url: rec.registry_url.clone(),
            initial_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            allow_insecure_http: effective_allow_insecure_http,
        },
        shares: Vec::new(),
        shares_file: Some(shares_file_path),
        streams_file: Some(streams_file_path),
        pid_file: Some(pid_file_path),
    };

    let cfg_bytes = serde_json::to_vec_pretty(&cfg)?;
    atomic_write_0600(&req.out_path, &cfg_bytes)?;
    let resolved_cfg_path = std::fs::canonicalize(&req.out_path).unwrap_or(req.out_path);

    let verified_against_state = local_state.is_some();
    rec.hostd_config_path = Some(resolved_cfg_path.clone());
    if let Some(binding) = pen_slug_binding {
        rec.pen_slug_binding = Some(binding);
    } else if verified_against_state {
        rec.pen_slug_binding = None;
    }

    Ok(InitHostdConfigOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug.clone(),
        pen_apex: rec.pen_apex.clone(),
        host_pubkey: rec.device_pubkey,
        pinned_genesis_hash: rec.genesis_hash,
        pinned_pk_owner: rec.genesis_pk_owner,
        min_owner_epoch,
        config_path: resolved_cfg_path,
        key_path: resolved_key_path,
        authority_log_path,
        host_active_verified,
        acme_enabled: cfg.acme.is_some(),
    })
}

/// Writes an enrolled host device's `0600` `hostd.key` (64-hex Ed25519 transport seed —
/// never returned or printed to stdout) and `0600` `hostd.json` ready for `hogman-hostd serve`.
pub fn init_hostd_config(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    req: InitHostdConfigRequest,
) -> anyhow::Result<InitHostdConfigOutcome> {
    reject_identical_output_paths(&req.out_path, &req.key_out_path)?;
    validate_private_output_target(&req.key_out_path)?;
    validate_private_output_target(&req.out_path)?;

    store.reload()?;
    let group_id = resolve_pen(store, &req.pen)?.group_id;
    let (_, outcome) = store.mutate_pen_with_locked_post_commit(
        &group_id,
        None,
        |_| Ok(()),
        |disk_rec, root_dir| {
            init_hostd_config_locked(root_dir, disk_rec, None, keychain, req)
                .map_err(|e| CliError::Config(e.to_string()))
        },
    )?;
    Ok(outcome)
}

/// Maximum size of an existing `hostd.json` file updated in place (`1 MiB`).
const MAX_HOSTD_CONFIG_UPDATE_BYTES: usize = 1024 * 1024;

/// Atomically updates `pen_slug_binding` inside an existing `0600` `hostd.json` file for
/// `group_id` whenever a newer (or previously absent) verified `PenSlugBinding` arrives (`R3-ops-2`),
/// assuming the caller ALREADY holds exclusive `.state.lock` (never re-acquires `.state.lock`).
///
/// Enforces `O_NOFOLLOW | O_NONBLOCK`, regular file, owner UID, `0600`/`0400` permissions, and
/// Windows reparse-point checks via `read_private_file_bounded_readonly`.
pub(crate) fn refresh_hostd_config_pen_slug_binding_locked(
    config_path: &Path,
    group_id: &GroupId,
    binding: &PenSlugBinding,
) -> anyhow::Result<bool> {
    if binding.group_id != *group_id {
        bail!("PenSlugBinding group_id does not match target group_id");
    }
    let Some(raw) = crate::state::read_private_file_bounded_readonly(
        config_path,
        MAX_HOSTD_CONFIG_UPDATE_BYTES,
    )?
    else {
        return Ok(false);
    };
    let mut doc: serde_json::Value = serde_json::from_slice(&raw)?;
    let Some(obj) = doc.as_object_mut() else {
        bail!(
            "hostd config '{}' must be a JSON object",
            config_path.display()
        );
    };
    let cfg_gid = obj
        .get("group_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if cfg_gid != group_id.to_hex() {
        return Ok(false);
    }
    if let Some(existing_val) = obj.get("pen_slug_binding")
        && let Ok(existing) = serde_json::from_value::<PenSlugBinding>(existing_val.clone())
        && (existing == *binding || existing.owner_epoch > binding.owner_epoch)
    {
        return Ok(false);
    }
    obj.insert(
        "pen_slug_binding".to_owned(),
        serde_json::to_value(binding)?,
    );
    let updated_bytes = serde_json::to_vec_pretty(&doc)?;
    atomic_write_0600(config_path, &updated_bytes)?;
    Ok(true)
}

/// Atomically updates `pen_slug_binding` inside an existing `0600` `hostd.json` file for
/// `group_id` whenever a newer (or previously absent) verified `PenSlugBinding` arrives (`R3-ops-2`),
/// serialized behind `<parent>/.state.lock`.
///
/// Callers already holding `.state.lock` MUST call
/// [`refresh_hostd_config_pen_slug_binding_locked`] instead to avoid re-entrant locking.
///
/// Returns `Ok(true)` if `hostd.json` was updated, `Ok(false)` if the file does not exist,
/// belongs to a different `group_id`, or already carries an equal-or-newer `owner_epoch`.
pub fn refresh_hostd_config_pen_slug_binding(
    config_path: &Path,
    group_id: &GroupId,
    binding: &PenSlugBinding,
) -> anyhow::Result<bool> {
    if binding.group_id != *group_id {
        bail!("PenSlugBinding group_id does not match target group_id");
    }
    match std::fs::symlink_metadata(config_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    }
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _lock = crate::state::acquire_state_lock_exclusive(parent)?;
    refresh_hostd_config_pen_slug_binding_locked(config_path, group_id, binding)
}

/// Removes a stale `pen_slug_binding` (`owner_epoch < active_owner_epoch`, mismatched
/// `group_id`, or unparseable value) from an existing `0600` `hostd.json` file for
/// `group_id` while the caller ALREADY holds exclusive `.state.lock` (never re-acquires `.state.lock`).
pub(crate) fn strip_stale_hostd_config_pen_slug_binding_locked(
    config_path: &Path,
    group_id: &GroupId,
    active_owner_epoch: u64,
) -> anyhow::Result<bool> {
    let Some(raw) = crate::state::read_private_file_bounded_readonly(
        config_path,
        MAX_HOSTD_CONFIG_UPDATE_BYTES,
    )?
    else {
        return Ok(false);
    };
    let mut doc: serde_json::Value = serde_json::from_slice(&raw)?;
    let Some(obj) = doc.as_object_mut() else {
        bail!(
            "hostd config '{}' must be a JSON object",
            config_path.display()
        );
    };
    let cfg_gid = obj
        .get("group_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if cfg_gid != group_id.to_hex() {
        return Ok(false);
    }
    let Some(existing_val) = obj.get("pen_slug_binding") else {
        return Ok(false);
    };
    if let Ok(existing) = serde_json::from_value::<PenSlugBinding>(existing_val.clone())
        && existing.group_id == *group_id
        && existing.owner_epoch >= active_owner_epoch
    {
        return Ok(false);
    }
    obj.remove("pen_slug_binding");
    let updated_bytes = serde_json::to_vec_pretty(&doc)?;
    atomic_write_0600(config_path, &updated_bytes)?;
    Ok(true)
}

/// Removes a stale `pen_slug_binding` (`owner_epoch < active_owner_epoch`, mismatched
/// `group_id`, or unparseable value) from an existing `0600` `hostd.json` file for
/// `group_id` when `owner_epoch` advances after `RotateOwner` and no current-epoch binding
/// is available yet (`C5`), serialized behind `<parent>/.state.lock`.
///
/// Callers already holding `.state.lock` MUST call
/// [`strip_stale_hostd_config_pen_slug_binding_locked`] instead to avoid re-entrant locking.
///
/// Returns `Ok(true)` if a stale binding was stripped, `Ok(false)` if the file does not
/// exist, belongs to another pen, has no binding, or already carries a current-epoch binding.
pub fn strip_stale_hostd_config_pen_slug_binding(
    config_path: &Path,
    group_id: &GroupId,
    active_owner_epoch: u64,
) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(config_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    }
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _lock = crate::state::acquire_state_lock_exclusive(parent)?;
    strip_stale_hostd_config_pen_slug_binding_locked(config_path, group_id, active_owner_epoch)
}

fn validate_contact_mailto_basic(contact: &str) -> anyhow::Result<()> {
    let trimmed = contact.trim();
    let Some(addr) = trimmed.strip_prefix("mailto:") else {
        bail!("--acme-contact must start with mailto: (got {contact:?})");
    };
    let Some((local, domain)) = addr.split_once('@') else {
        bail!("invalid --acme-contact email: {contact:?}");
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || addr
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'<' || b == b'>')
    {
        bail!("invalid --acme-contact email: {contact:?}");
    }
    Ok(())
}

fn normalize_path_for_equality(path: &Path) -> anyhow::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    // Canonicalize the deepest existing ancestor (e.g. /tmp -> /private/tmp on macOS)
    // while keeping any non-existent suffix components intact.
    let mut existing = normalized.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(p) if !p.as_os_str().is_empty() => existing = p,
            _ => break,
        }
    }
    if let Ok(mut canon) = std::fs::canonicalize(existing) {
        for part in tail.into_iter().rev() {
            canon.push(part);
        }
        return Ok(canon);
    }
    Ok(normalized)
}

fn reject_identical_output_paths(out_path: &Path, key_out_path: &Path) -> anyhow::Result<()> {
    if out_path == key_out_path
        || normalize_path_for_equality(out_path)? == normalize_path_for_equality(key_out_path)?
    {
        bail!(
            "--out ({}) and --key-out ({}) must not refer to the same path",
            out_path.display(),
            key_out_path.display()
        );
    }
    Ok(())
}

fn validate_private_output_target(target: &Path) -> anyhow::Result<()> {
    if target.file_name().is_none() {
        bail!(
            "refusing to write private file {}: path must end in a regular filename",
            target.display()
        );
    }
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write private file {}: target is a symlink",
                    target.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to write private file {}: target exists and is not a regular file",
                    target.display()
                );
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    bail!(
                        "refusing to write private file {}: target is a Windows reparse point",
                        target.display()
                    );
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing to overwrite private file {} owned by UID {} (expected UID {expected_uid})",
                        target.display(),
                        meta.uid()
                    );
                }
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & 0o7177) != 0 {
                    bail!(
                        "refusing to overwrite private file {} with insecure mode {:04o} (must be 0600 or 0400)",
                        target.display(),
                        mode
                    );
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write private file {}: parent directory {} is a symlink",
                    target.display(),
                    parent.display()
                );
            }
            if !meta.file_type().is_dir() {
                bail!(
                    "refusing to write private file {}: parent {} is not a directory",
                    target.display(),
                    parent.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn atomic_write_0600(target: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    validate_private_output_target(target)?;

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    // Re-verify parent metadata after create_dir_all (fail closed on symlink or non-dir).
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        bail!(
            "refusing to write private file {}: parent {} is a symlink or not a directory",
            target.display(),
            parent.display()
        );
    }

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating temp filename suffix"))?;

    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hogman");
    let tmp_path = parent.join(format!(".{base_name}.tmp-{}", hex::encode(rand_suffix)));
    rand_suffix.zeroize();

    let res: std::io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(crate::state::unix_o_nofollow());
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts
                .read(true)
                .custom_flags(crate::state::unix_o_directory() | crate::state::unix_o_nofollow());
            if let Ok(dir_file) = dir_opts.open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = crate::state::wipe_and_remove_private_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}
