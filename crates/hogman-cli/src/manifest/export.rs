//! Read-only, zero-network, secret-free `hogman export` implementation (`v1.1 §2.6`).
//!
//! Security & truthfulness invariants:
//! - Performs ZERO network calls (no `RegistryClient`, no `iroh::Endpoint`).
//! - Opens ZERO secret stores (no `HotKeychain`, no `OwnerKeyVault`, no `wakes.json`,
//!   no `developer_api.json`, no ACME key files).
//! - Enforces D-56 truthfulness: inspects `hostd.json` and (if standalone `hogman-hostd` is
//!   live) `<pid_file>.mode.json`, failing closed whenever `sealed_sidecar == true` or inline
//!   `hostd.json` shares exist that `hogman.toml` cannot express.
//! - `-o/--out` writes clean BOM-free UTF-8 atomically with normal umask/user permissions
//!   while strictly rejecting symlinks and Windows reparse points at the destination path.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::bail;
use hogman_dag::{AuthorityState, DirectorySnapshot, Ed25519PublicKey};
use hogman_hostd::config::{
    LocalShareKind, LocalShareSpec, LocalStreamSpec, LocalStreamsFile, SetCookieGuardMode,
};

use crate::cli::{resolve_stream_peer_arg, sanitize_cli_display};
use crate::daemon::{LocalDialSpec, LocalDialsFile, default_dials_file_path};
use crate::ops::{
    collect_existing_host_overrides, default_shares_file_path, default_streams_file_path,
    extract_port_from_backend_addr, load_local_shares_file_optional,
};
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus, atomic_write_public_utf8};

use super::schema::{
    DialManifestEntry, HogmanManifest, ListenerManifestEntry, PenManifest, SetCookieGuardManifest,
    ShareKindManifest, ShareManifestEntry,
};
use super::validate::{inspect_pen_hostd_constraints, share_uses_lan_identity_headers};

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

/// Exports current local shares, persistent listeners, and persistent dials into canonical
/// `version = 1` `hogman.toml` with zero network calls and zero secret-store access.
pub fn export_manifest(state_dir: &Path, opts: &ExportOptions) -> anyhow::Result<ExportReport> {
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

    // Probe whether `hogman daemon` local IPC is currently active so standalone hostd mode file
    // inspection runs strictly when standalone hostd (not unified daemon) is active.
    let ipc_sock_path = crate::daemon::default_ipc_socket_path(state_dir);
    let ipc_active = crate::daemon::is_daemon_lock_held(state_dir)
        && crate::daemon::is_ipc_endpoint_present(&ipc_sock_path);

    let mut manifest = HogmanManifest::empty();
    let mut warnings = Vec::new();

    for rec in &target_records {
        // D-56 truthfulness check: never silently drop sealed_sidecar or inline hostd.json shares!
        let hostd_info = inspect_pen_hostd_constraints(state_dir, rec, ipc_active)?;
        if hostd_info.hostd_json_sealed_sidecar {
            let src = hostd_info
                .hostd_json_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "hostd.json".to_owned());
            bail!(
                "cannot truthfully export pen '{}': '{}' has sealed_sidecar = true, which hogman.toml cannot represent",
                rec.pen_slug,
                src
            );
        }
        if hostd_info.hostd_json_inline_shares {
            let src = hostd_info
                .hostd_json_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "hostd.json".to_owned());
            bail!(
                "cannot truthfully export pen '{}': '{}' defines inline shares (such as UnixSocket shares) that hogman.toml cannot represent",
                rec.pen_slug,
                src
            );
        }
        if let Some(ref live) = hostd_info.standalone_hostd {
            match &live.mode {
                Err(reason) => {
                    bail!(
                        "cannot truthfully export pen '{}': standalone hogman-hostd (PID {}) runtime mode file '{}' is missing or unreadable ({reason})",
                        rec.pen_slug,
                        live.pid,
                        live.mode_path.display()
                    );
                }
                Ok(mode) if mode.sealed_sidecar => {
                    bail!(
                        "cannot truthfully export pen '{}': standalone hogman-hostd (PID {}) is running in sealed_sidecar mode ('{}'), which hogman.toml cannot represent",
                        rec.pen_slug,
                        live.pid,
                        live.mode_path.display()
                    );
                }
                Ok(_) => {}
            }
        }

        let authority_state = store.load_pen_authority_log(&rec.group_id)?;
        let shares_path = default_shares_file_path(state_dir, &rec.group_id);
        let streams_path = default_streams_file_path(state_dir, &rec.group_id);
        let dials_path = default_dials_file_path(state_dir, &rec.group_id);

        let shares_file = load_local_shares_file_optional(&shares_path)?;
        let streams_file = LocalStreamsFile::load_from_file_optional(&streams_path)?;
        let dials_file = LocalDialsFile::load_from_file_optional(&dials_path)?;

        let (display_overrides, port_overrides) = collect_existing_host_overrides(rec);

        let mut pen_manifest = PenManifest::default();
        if rec.accept_incoming_sends {
            pen_manifest.accept_incoming_sends = Some(true);
        }

        if let Some(sf) = shares_file {
            let mut sorted = sf.shares;
            sorted.sort_by(|a, b| a.slug.cmp(&b.slug));
            for spec in sorted {
                let entry = export_share_entry(
                    &spec,
                    display_overrides.get(&spec.slug).cloned(),
                    port_overrides.get(&spec.slug).copied(),
                )?;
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
                    authority_state.as_ref(),
                    rec.directory.as_ref(),
                    &mut warnings,
                )?;
                pen_manifest.listeners.insert(spec.service, entry);
            }
        }

        if let Some(df) = dials_file {
            let mut sorted = df.dials;
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for spec in sorted {
                let entry = export_dial_entry(
                    &rec.pen_slug,
                    &spec,
                    authority_state.as_ref(),
                    rec.directory.as_ref(),
                    &mut warnings,
                )?;
                pen_manifest.dials.insert(spec.name, entry);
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

fn export_share_entry(
    spec: &LocalShareSpec,
    display_name: Option<String>,
    published_port: Option<u16>,
) -> anyhow::Result<ShareManifestEntry> {
    let display_name = display_name.filter(|dn| dn != &spec.slug);
    match spec.kind {
        LocalShareKind::Web => {
            let allow_lan_identity = share_uses_lan_identity_headers(spec);
            let upstream_ca_pem = spec
                .upstream_ca_pem
                .as_ref()
                .map(|p| path_to_utf8_string("upstream_ca_pem", p))
                .transpose()?;
            Ok(ShareManifestEntry {
                kind: ShareKindManifest::Web,
                display_name,
                target: spec.upstream_url.clone(),
                upstream_host: spec.upstream_host.clone(),
                upstream_ca_pem,
                upstream_cert_sha256: spec.upstream_cert_sha256.clone(),
                upstream_server_name: spec.upstream_server_name.clone(),
                identity_headers: if spec.identity_headers.enabled {
                    Some(true)
                } else {
                    None
                },
                allow_lan_identity_headers: if allow_lan_identity { Some(true) } else { None },
                set_cookie_guard: match spec.set_cookie_guard {
                    SetCookieGuardMode::Strip => None,
                    SetCookieGuardMode::Reject => Some(SetCookieGuardManifest::Reject),
                },
                forwarded_headers: if spec.forwarded_headers == Some(false) {
                    Some(false)
                } else {
                    None
                },
                path: None,
                allow_directory_listing: None,
                download_only: None,
                trusted_site: None,
                proto: None,
                default_port: None,
                direct_only: if spec.direct_only { Some(true) } else { None },
            })
        }
        LocalShareKind::Folder => {
            let root = spec.root_dir.as_ref().ok_or_else(|| {
                anyhow::anyhow!("folder share '{}' missing root_dir", spec.slug)
            })?;
            let path_str = path_to_utf8_string("path", root)?;
            Ok(ShareManifestEntry {
                kind: ShareKindManifest::Folder,
                display_name,
                target: None,
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: None,
                allow_lan_identity_headers: None,
                set_cookie_guard: None,
                forwarded_headers: None,
                path: Some(path_str),
                allow_directory_listing: if spec.allow_directory_listing {
                    None
                } else {
                    Some(false)
                },
                download_only: if spec.download_only { Some(true) } else { None },
                trusted_site: if spec.trusted_site { Some(true) } else { None },
                proto: None,
                default_port: None,
                direct_only: if spec.direct_only { Some(true) } else { None },
            })
        }
        LocalShareKind::Game => {
            let target_port = spec
                .backend_addr
                .as_deref()
                .and_then(extract_port_from_backend_addr);
            let default_port = published_port.filter(|p| Some(*p) != target_port);
            Ok(ShareManifestEntry {
                kind: ShareKindManifest::Game,
                display_name,
                target: spec.backend_addr.clone(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: None,
                allow_lan_identity_headers: None,
                set_cookie_guard: None,
                forwarded_headers: None,
                path: None,
                allow_directory_listing: None,
                download_only: None,
                trusted_site: None,
                proto: spec.game_proto.clone(),
                default_port,
                direct_only: None,
            })
        }
    }
}

fn export_listener_entry(
    pen_slug: &str,
    spec: &LocalStreamSpec,
    authority_state: Option<&AuthorityState>,
    directory: Option<&DirectorySnapshot>,
    warnings: &mut Vec<String>,
) -> anyhow::Result<ListenerManifestEntry> {
    let mut allow_peers = Vec::with_capacity(spec.allowed_peers.len());
    for peer_hex in &spec.allowed_peers {
        let formatted = format_export_peer(
            pen_slug,
            &format!("listener '{}'", spec.service),
            peer_hex,
            false,
            authority_state,
            directory,
            warnings,
        );
        allow_peers.push(formatted);
    }
    allow_peers.sort();
    allow_peers.dedup();

    Ok(ListenerManifestEntry {
        target: spec.target_tcp.map(|a| a.to_string()),
        target_unix: spec.target_unix.clone(),
        allow_peers,
        http_identity: spec.http_identity,
        allow_loopback_identity_headers: spec.allow_loopback_identity_headers,
        allow_relay: spec.allow_relay,
        allow_sensitive_port: spec.allow_sensitive_port,
        max_concurrent_streams: spec.max_concurrent_streams,
        max_streams_per_peer: spec.max_streams_per_peer,
        max_body_bytes: spec.max_body_bytes,
        response_header_timeout_secs: spec.upstream_response_header_timeout_secs,
        log_requests: spec.log_requests,
    })
}

fn export_dial_entry(
    pen_slug: &str,
    spec: &LocalDialSpec,
    authority_state: Option<&AuthorityState>,
    directory: Option<&DirectorySnapshot>,
    warnings: &mut Vec<String>,
) -> anyhow::Result<DialManifestEntry> {
    let peer = format_export_peer(
        pen_slug,
        &format!("dial '{}'", spec.name),
        &spec.peer_id,
        true,
        authority_state,
        directory,
        warnings,
    );
    Ok(DialManifestEntry {
        service: spec.service.clone(),
        peer,
        bind: spec.bind_tcp.map(|a| a.to_string()),
        bind_unix: spec.bind_unix.clone(),
        http: spec.http_mode,
        allow_relay: spec.allow_relay,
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
        bail!(
            "cannot export non-absolute {field} '{}'",
            path.display()
        );
    }
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow::anyhow!("cannot export non-UTF-8 {field} '{}'", path.display()))
}

// Keep unused-import lints clean on all platforms.
const _: fn() -> BTreeMap<String, PenManifest> = BTreeMap::new;
