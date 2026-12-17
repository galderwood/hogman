//! `hogman-hostd` configuration and `0600` secret key file initialization (`init_hostd_config`).

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::Serialize;
use tracing::warn;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{Ed25519PublicKey, EntryHash, GroupId, derive_pen_transport_key};

use crate::state::{ClientStore, KeychainStore, validate_control_plane_url};

use super::host_shares::{default_hostd_pid_path, default_shares_file_path};
use super::{load_or_init_master_seed, resolve_pen};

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
    registry_watch: HostdRegistryWatchJson,
    shares: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shares_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid_file: Option<PathBuf>,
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

    let rec = resolve_pen(store, &req.pen)?.clone();
    if rec.is_quarantined() {
        bail!(
            "pen '{}' is Quarantined; recover ownership before generating hostd config",
            rec.pen_slug
        );
    }

    validate_control_plane_url("registry", &rec.registry_url, req.allow_insecure_http)?;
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

    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            rec.device_pubkey.to_hex()
        );
    }

    let local_state = store.load_pen_authority_log(&rec.group_id)?;
    let host_active_verified = local_state
        .as_ref()
        .is_some_and(|st| st.is_host_active(&rec.device_pubkey));

    if !host_active_verified {
        if !req.force {
            bail!(
                "device {} is not yet verified as an active host (is_host=true) in synced Layer-0 authority log for pen '{}'; run `hogman sync --pen {}` after joining with `--server` and owner approval, or pass --force",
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

    let authority_log_raw = store.authority_log_path(&rec.group_id);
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

    let canonical_state_dir =
        std::fs::canonicalize(store.root_dir()).unwrap_or_else(|_| store.root_dir().to_path_buf());
    let shares_file_path = default_shares_file_path(&canonical_state_dir, &rec.group_id);
    let pid_file_path = default_hostd_pid_path(&shares_file_path);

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
        registry_watch: HostdRegistryWatchJson {
            registry_url: rec.registry_url,
            initial_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            allow_insecure_http: effective_allow_insecure_http,
        },
        shares: Vec::new(),
        shares_file: Some(shares_file_path),
        pid_file: Some(pid_file_path),
    };

    let cfg_bytes = serde_json::to_vec_pretty(&cfg)?;
    atomic_write_0600(&req.out_path, &cfg_bytes)?;
    let resolved_cfg_path = std::fs::canonicalize(&req.out_path).unwrap_or(req.out_path);

    Ok(InitHostdConfigOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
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
    aws_lc_rs::rand::SecureRandom::fill(
        &aws_lc_rs::rand::SystemRandom::new(),
        &mut rand_suffix,
    )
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
                .custom_flags(crate::state::unix_o_nofollow());
            if let Ok(dir_file) = dir_opts.open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}
