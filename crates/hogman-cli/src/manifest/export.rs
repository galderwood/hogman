//! Read-only, zero-network, secret-free `hogman export` implementation (`v0.2.15` 11-field schema).
//!
//! Security & truthfulness invariants:
//! - Performs ZERO network calls (no `RegistryClient`, no `iroh::Endpoint`).
//! - Opens ZERO secret stores (no `HotKeychain`, no `OwnerKeyVault`,
//!   no `developer_api.json`, no ACME key files).
//! - ALWAYS prints `direct_only = true|false` explicitly on every exported listener.
//! - `-o/--out` writes clean BOM-free UTF-8 atomically with normal umask/user permissions
//!   while strictly rejecting symlinks and Windows reparse points at the destination path.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::bail;
use hogman_dag::{AuthorityState, DirectorySnapshot, Ed25519PublicKey};
use hogman_hostd::config::{
    LocalAllowedPeers, LocalShareKind, LocalShareSpec, LocalStreamSpec, LocalStreamsFile,
};

use crate::cli::{resolve_stream_peer_arg, sanitize_cli_display};
use crate::daemon::{LocalConnectSpec, LocalConnectsFile, default_connects_file_path};
use crate::ops::{
    default_shares_file_path, default_streams_file_path, load_local_shares_file_optional,
};
use crate::service::load_services_ledger_optional;
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus, atomic_write_public_utf8};

use super::schema::{
    AllowManifestValue, ConnectManifestEntry, HogmanManifest, ListenerManifestEntry, PenManifest,
    ServiceManifestEntry, ShareManifestEntry, resolve_system_home_dir,
    shorten_listener_home_placeholder, shorten_service_placeholders,
};

/// Options for [`export_manifest`].
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    /// Optional single-pen filter (`--pen <SLUG>`).
    pub pen: Option<String>,
    /// Optional destination file (`-o/--out <FILE>`); when `None`, caller prints to stdout.
    pub out_file: Option<PathBuf>,
}

/// Result of [`export_manifest`].
#[derive(Debug, Clone)]
pub struct ExportReport {
    pub manifest: HogmanManifest,
    pub toml: String,
    pub out_file: Option<PathBuf>,
    /// Sanitized warnings intended strictly for `stderr` (never `stdout`), e.g. revoked peers.
    pub warnings: Vec<String>,
}

/// Exports current managed addon services (full-host export only), local shares, persistent
/// listeners, and persistent connects into canonical `version = 1` `hogman.toml` with zero
/// network calls and zero secret-store access.
pub fn export_manifest(state_dir: &Path, opts: &ExportOptions) -> anyhow::Result<ExportReport> {
    let home_dir = resolve_system_home_dir();
    export_manifest_with_home(state_dir, opts, home_dir.as_deref())
}

/// Same as [`export_manifest`] with an explicit injectable `home_dir` for deterministic tests.
pub fn export_manifest_with_home(
    state_dir: &Path,
    opts: &ExportOptions,
    home_dir: Option<&Path>,
) -> anyhow::Result<ExportReport> {
    let mut store = ClientStore::open_readonly(state_dir.to_path_buf())?;

    let mut target_records: Vec<PenClientRecord> = if let Some(ref pen_slug) = opts.pen {
        let trimmed = pen_slug.trim();
        let rec = crate::ops::resolve_pen(&store, trimmed)?.clone();
        if !matches!(rec.status, PenLifecycleStatus::Active) {
            bail!("pen '{}' is not active", rec.pen_slug);
        }
        vec![rec]
    } else {
        store
            .list_pens()
            .into_iter()
            .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
            .cloned()
            .collect()
    };
    target_records.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug));

    let mut manifest = HogmanManifest::empty();
    let mut warnings = Vec::new();

    // Full-host export includes `[services]` when `services.json` is non-empty, shortening
    // `<state_dir>` first and `$HOME` second; single-pen `--pen` exports always keep `services = None`.
    if opts.pen.is_none() {
        let ledger = load_services_ledger_optional(state_dir)?;
        if !ledger.services.is_empty() {
            let mut exported_services = BTreeMap::new();
            for (slug, spec) in ledger.services {
                let exec = spec
                    .exec
                    .iter()
                    .map(|arg| shorten_service_placeholders(arg, home_dir, state_dir))
                    .collect();
                let cwd = spec
                    .cwd
                    .as_deref()
                    .map(|dir| shorten_service_placeholders(dir, home_dir, state_dir));
                exported_services.insert(slug, ServiceManifestEntry { exec, cwd });
            }
            manifest.services = Some(exported_services);
        }
    }

    for rec in &target_records {
        let authority_state = store.load_pen_authority_log(&rec.group_id)?;
        let shares_path = default_shares_file_path(state_dir, &rec.group_id);
        let streams_path = default_streams_file_path(state_dir, &rec.group_id);
        let connects_path = default_connects_file_path(state_dir, &rec.group_id);

        let shares_file = load_local_shares_file_optional(&shares_path)?;
        let streams_file = LocalStreamsFile::load_from_file_optional(&streams_path)?;
        let connects_file = LocalConnectsFile::load_from_file_optional(&connects_path)?;

        let mut pen_manifest = PenManifest::default();

        if let Some(sf) = shares_file {
            let mut sorted = sf.shares;
            sorted.sort_by(|a, b| a.slug.cmp(&b.slug));
            for spec in sorted {
                let entry = export_share_entry(&spec)?;
                pen_manifest.shares.insert(spec.slug, entry);
            }
        }

        if let Some(stf) = streams_file {
            let mut sorted = stf.streams;
            sorted.sort_by(|a, b| a.service.cmp(&b.service));
            for spec in sorted {
                let entry = export_listener_entry(
                    &rec.pen_slug,
                    &spec,
                    home_dir,
                    authority_state.as_ref(),
                    rec.directory.as_ref(),
                    &mut warnings,
                )?;
                pen_manifest.listeners.insert(spec.service, entry);
            }
        }

        if let Some(cf) = connects_file {
            let mut sorted = cf.connects;
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for spec in sorted {
                let entry = export_connect_entry(
                    &rec.pen_slug,
                    &spec,
                    authority_state.as_ref(),
                    rec.directory.as_ref(),
                    &mut warnings,
                )?;
                pen_manifest.connects.insert(spec.name, entry);
            }
        }

        if !pen_manifest.is_empty() {
            manifest.pens.insert(rec.pen_slug.clone(), pen_manifest);
        }
    }

    let toml = manifest.to_canonical_toml()?;

    if let Some(ref out_path) = opts.out_file {
        atomic_write_public_utf8(out_path, &toml)?;
    }

    Ok(ExportReport {
        manifest,
        toml,
        out_file: opts.out_file.clone(),
        warnings,
    })
}

fn export_share_entry(spec: &LocalShareSpec) -> anyhow::Result<ShareManifestEntry> {
    match spec.kind {
        LocalShareKind::Web => Ok(ShareManifestEntry {
            target: spec.upstream_url.clone(),
            path: None,
            direct_only: if spec.direct_only { Some(true) } else { None },
            tls_pin: spec.tls_pin.clone(),
        }),
        LocalShareKind::Folder => {
            let root = spec
                .root_dir
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("folder share '{}' missing root_dir", spec.slug))?;
            let path_str = path_to_utf8_string("path", root)?;
            Ok(ShareManifestEntry {
                target: None,
                path: Some(path_str),
                direct_only: if spec.direct_only { Some(true) } else { None },
                tls_pin: None,
            })
        }
    }
}

fn export_listener_entry(
    pen_slug: &str,
    spec: &LocalStreamSpec,
    home_dir: Option<&Path>,
    authority_state: Option<&AuthorityState>,
    directory: Option<&DirectorySnapshot>,
    warnings: &mut Vec<String>,
) -> anyhow::Result<ListenerManifestEntry> {
    let target = match (&spec.target_addr, &spec.target_unix) {
        (Some(addr), None) => addr.to_string(),
        (None, Some(unix)) => shorten_listener_home_placeholder(unix, home_dir),
        _ => bail!(
            "cannot export listener '{}': invalid target specification",
            spec.service
        ),
    };
    let peer_identity_key = spec
        .peer_identity_key
        .as_deref()
        .map(|p| shorten_listener_home_placeholder(p, home_dir));

    let allow = match &spec.allowed_peers {
        LocalAllowedPeers::All => AllowManifestValue::All,
        LocalAllowedPeers::Explicit(peers) => {
            let mut formatted_peers = Vec::with_capacity(peers.len());
            for peer_hex in peers {
                formatted_peers.push(format_export_peer(
                    pen_slug,
                    &format!("listener '{}'", spec.service),
                    peer_hex,
                    false,
                    authority_state,
                    directory,
                    warnings,
                ));
            }
            formatted_peers.sort();
            formatted_peers.dedup();
            AllowManifestValue::Explicit(formatted_peers)
        }
    };

    let proto = match spec.proto {
        hogman_dag::StreamProto::Tcp => None,
        hogman_dag::StreamProto::Udp => Some("udp".to_owned()),
        hogman_dag::StreamProto::TcpUdp => Some("tcp_udp".to_owned()),
    };

    Ok(ListenerManifestEntry {
        target,
        allow,
        proto,
        direct_only: spec.direct_only,
        http_identity: spec.http_identity,
        peer_identity_key,
    })
}

fn export_connect_entry(
    pen_slug: &str,
    spec: &LocalConnectSpec,
    authority_state: Option<&AuthorityState>,
    directory: Option<&DirectorySnapshot>,
    warnings: &mut Vec<String>,
) -> anyhow::Result<ConnectManifestEntry> {
    let bind = match (&spec.bind_tcp, &spec.bind_unix) {
        (Some(addr), None) => addr.to_string(),
        (None, Some(unix)) => unix.clone(),
        _ => bail!(
            "cannot export connect '{}': invalid bind specification",
            spec.name
        ),
    };
    let peer = spec.peer_id.as_deref().map(|peer_hex| {
        format_export_peer(
            pen_slug,
            &format!("connect '{}'", spec.name),
            peer_hex,
            true,
            authority_state,
            directory,
            warnings,
        )
    });
    Ok(ConnectManifestEntry {
        service: spec.service.clone(),
        bind,
        peer,
        browser_exit: spec.browser_exit,
    })
}

/// Formats a persisted 64-hex `peer_id` as unambiguous `@handle/device` (round-trip verified
/// through [`resolve_stream_peer_arg`]), falling back to lowercase 64-hex if ambiguous,
/// missing from the directory, or revoked (emitting a sanitized stderr warning when revoked).
fn format_export_peer(
    pen_slug: &str,
    entry_label: &str,
    peer_hex: &str,
    require_host: bool,
    authority_state: Option<&AuthorityState>,
    directory: Option<&DirectorySnapshot>,
    warnings: &mut Vec<String>,
) -> String {
    let lower = peer_hex.trim().to_ascii_lowercase();
    let Ok(pk) = Ed25519PublicKey::from_hex(&lower) else {
        return lower;
    };

    if let Some(state) = authority_state {
        if state.revoked_pubkeys().contains(&pk) {
            let short: String = lower.chars().take(12).collect();
            warnings.push(format!(
                "Warning: pen '{}' {entry_label} references revoked peer {short}; exported as raw 64-hex peer_id",
                sanitize_cli_display(pen_slug)
            ));
            return lower;
        }
        if let Some(profile) = directory.and_then(|d| d.members.get(&pk)) {
            let candidate = format!("@{}/{}", profile.handle, profile.device_name);
            if let Ok(resolved) =
                resolve_stream_peer_arg(state, directory, &candidate, require_host)
                && resolved.peer_id == pk
            {
                return candidate;
            }
        }
    }
    lower
}

fn path_to_utf8_string(field: &str, path: &Path) -> anyhow::Result<String> {
    if !path.is_absolute() {
        bail!("cannot export non-absolute {field} '{}'", path.display());
    }
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow::anyhow!("cannot export non-UTF-8 {field} '{}'", path.display()))
}

const _: fn() -> BTreeMap<String, PenManifest> = BTreeMap::new;
