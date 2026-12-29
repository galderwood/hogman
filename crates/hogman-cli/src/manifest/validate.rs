//! Phase 0 validation, `hostd.json` / standalone `<pid_file>.mode.json` inspection,
//! desired-state synthesis, diff computation, widened elevation gate (`@swinherd` `#6204` Q2),
//! and human-readable plan rendering for `hogman apply`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::bail;
use hogman_dag::names::{ShareLabel, validate_pen_slug, validate_share_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519PublicKey, GameProtocol, GroupId, HOST_SHARES_MAX_BYTES,
    HOST_SHARES_MAX_ENTRIES, HostShareEntry, HostSharesPayload, validate_directory_display_str,
};
use hogman_hostd::config::{
    HostdConfig, HostdRuntimeModeFile, LocalShareKind, LocalShareSpec, LocalSharesFile,
    LocalStreamSpec, LocalStreamsFile, MAX_LOCAL_SHARES_FILE_BYTES, MAX_LOCAL_STREAMS_FILE_BYTES,
    MAX_PERSISTENT_STREAMS_PER_PEN, SetCookieGuardMode, TargetValidationPolicy, UpstreamTarget,
    parse_spki_sha256_pin, validate_folder_target, validate_game_target, validate_web_target,
};
use hogman_hostd::ssrf::{DialGuard, IdentityHeaderConfig, unmap_ip};
use hogman_net::stream::validate_stream_service_slug;

use crate::cli::{resolve_stream_peer_arg, sanitize_cli_display};
use crate::daemon::{
    DialBindTarget, LocalDialSpec, LocalDialsFile, MAX_LOCAL_DIALS_FILE_BYTES,
    MAX_PERSISTENT_DIALS_PER_PEN, MAX_PERSISTENT_DIALS_TOTAL, default_dials_file_path,
};
#[cfg(unix)]
use crate::ops::{StandaloneHostdStatus, probe_standalone_hostd_live};
use crate::ops::{
    build_merged_host_share_entries, collect_existing_host_overrides, default_cert_status_path,
    default_hostd_pid_path, default_shares_file_path, default_streams_file_path,
    load_local_shares_file_optional, validate_game_port, validate_identity_headers_for_web_url,
};
use crate::state::{PenClientRecord, pen_has_local_owner_custody_files};

use super::schema::{
    DialManifestEntry, HogmanManifest, ListenerManifestEntry, PenManifest, ShareKindManifest,
    ShareManifestEntry, validate_manifest_absolute_path,
};

/// Effective `hostd.json` + standalone `<pid_file>.mode.json` observations for one pen.
#[derive(Debug, Clone)]
pub(crate) struct PenHostdInspection {
    pub(crate) hostd_json_sealed_sidecar: bool,
    pub(crate) hostd_json_inline_shares: bool,
    pub(crate) hostd_json_inline_unix_shares: bool,
    pub(crate) hostd_json_path: Option<PathBuf>,
    pub(crate) standalone_hostd: Option<StandaloneHostdInspection>,
}

#[derive(Debug, Clone)]
pub(crate) struct StandaloneHostdInspection {
    pub(crate) pid: u32,
    pub(crate) pid_path: PathBuf,
    pub(crate) mode_path: PathBuf,
    pub(crate) mode: Result<HostdRuntimeModeFile, String>,
}

/// Inspects `hostd.json` (`rec.hostd_config_path`, `<state_dir>/hostd.json`,
/// `<pen_dir>/hostd.json`) and, on Unix when `ipc_active == false`, probes standalone
/// `hostd.pid` + `<pid_file>.lock` and reads `<pid_file>.mode.json` (`@swinherd` `#6211`).
///
/// Never consults `HOGMAN_SEALED_SIDECAR`.
pub(crate) fn inspect_pen_hostd_constraints(
    state_dir: &Path,
    rec: &PenClientRecord,
    ipc_active: bool,
) -> anyhow::Result<PenHostdInspection> {
    let pen_dir = state_dir.join("pens").join(rec.group_id.to_hex());
    let mut cfg_candidates: Vec<PathBuf> = Vec::new();
    if let Some(ref custom) = rec.hostd_config_path {
        cfg_candidates.push(custom.clone());
    }
    let state_hostd = state_dir.join("hostd.json");
    if !cfg_candidates.contains(&state_hostd) {
        cfg_candidates.push(state_hostd);
    }
    let pen_hostd = pen_dir.join("hostd.json");
    if !cfg_candidates.contains(&pen_hostd) {
        cfg_candidates.push(pen_hostd);
    }

    let mut hostd_json_sealed_sidecar = false;
    let mut hostd_json_inline_shares = false;
    let mut hostd_json_inline_unix_shares = false;
    let mut hostd_json_path = None;
    let mut pid_candidates: Vec<PathBuf> = Vec::new();

    for cfg_path in cfg_candidates {
        match std::fs::symlink_metadata(&cfg_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                bail!(
                    "failed inspecting hostd config {} for pen '{}': {err}",
                    cfg_path.display(),
                    rec.pen_slug
                );
            }
            Ok(_) => {}
        }
        let cfg = HostdConfig::load_from_file_unvalidated(&cfg_path).map_err(|err| {
            anyhow::anyhow!(
                "failed loading hostd config {} for pen '{}': {err}",
                cfg_path.display(),
                rec.pen_slug
            )
        })?;
        if cfg.group_id != rec.group_id {
            continue;
        }
        hostd_json_path = Some(cfg_path);
        if cfg.sealed_sidecar {
            hostd_json_sealed_sidecar = true;
        }
        if !cfg.shares.is_empty() {
            hostd_json_inline_shares = true;
            if cfg
                .shares
                .iter()
                .any(|s| matches!(s.target, UpstreamTarget::UnixSocket { .. }))
            {
                hostd_json_inline_unix_shares = true;
            }
        }
        if let Some(pid_p) = cfg.effective_pid_file()
            && !pid_candidates.contains(&pid_p)
        {
            pid_candidates.push(pid_p);
        }
    }

    let default_pid = default_hostd_pid_path(&default_shares_file_path(state_dir, &rec.group_id));
    if !pid_candidates.contains(&default_pid) {
        pid_candidates.push(default_pid);
    }

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut standalone_hostd = None;
    #[cfg(unix)]
    if !ipc_active {
        for pid_path in pid_candidates {
            if let StandaloneHostdStatus::Running {
                pid,
                pid_path,
                mode_path,
            } = probe_standalone_hostd_live(&pid_path)?
            {
                let mode = HostdRuntimeModeFile::load_from_file(&mode_path)
                    .map_err(|err| err.to_string());
                standalone_hostd = Some(StandaloneHostdInspection {
                    pid,
                    pid_path,
                    mode_path,
                    mode,
                });
                break;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (ipc_active, pid_candidates);

    Ok(PenHostdInspection {
        hostd_json_sealed_sidecar,
        hostd_json_inline_shares,
        hostd_json_inline_unix_shares,
        hostd_json_path,
        standalone_hostd,
    })
}

/// Validates platform-specific Phase 0 restrictions (`#[cfg(not(unix))]` / Windows).
///
/// Exposed with an explicit `is_windows` parameter so both Unix unit tests and native
/// Windows tests exercise the exact same fail-closed logic.
pub(crate) fn validate_platform_constraints(
    manifest: &HogmanManifest,
    selected_pens: &[String],
    is_windows: bool,
) -> anyhow::Result<()> {
    if !is_windows {
        return Ok(());
    }
    for pen_slug in selected_pens {
        let Some(pen) = manifest.pens.get(pen_slug) else {
            continue;
        };
        if pen.accept_incoming_sends == Some(true) {
            bail!(
                "pen '{pen_slug}': accept_incoming_sends is not yet supported on Windows (pending I-156 named-pipe IPC, native reparse-point confinement, and Mark-of-the-Web)"
            );
        }
        if !pen.listeners.is_empty() {
            let names: Vec<&str> = pen.listeners.keys().map(String::as_str).collect();
            bail!(
                "pen '{pen_slug}': declarative listeners ({}) are not yet supported on Windows",
                names.join(", ")
            );
        }
        if !pen.dials.is_empty() {
            let names: Vec<&str> = pen.dials.keys().map(String::as_str).collect();
            bail!(
                "pen '{pen_slug}': declarative dials ({}) are not yet supported on Windows",
                names.join(", ")
            );
        }
        for (share_slug, entry) in &pen.shares {
            if entry.kind == ShareKindManifest::Folder {
                bail!(
                    "pen '{pen_slug}' share '{share_slug}': folder shares are not yet supported on Windows"
                );
            }
            if let Some(ref target) = entry.target
                && (target.trim().starts_with("unix://")
                    || target.trim().ends_with(".sock"))
            {
                bail!(
                    "pen '{pen_slug}' share '{share_slug}': Unix-socket share targets are not yet supported on Windows"
                );
            }
        }
    }
    Ok(())
}

/// Kind of change computed for one resource during Phase 0 diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanDiffOp {
    Add,
    Update,
    Remove,
    Unchanged,
}

/// Single resource entry rendered in the Phase 0 apply plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanDiffItem {
    pub op: PlanDiffOp,
    pub category: &'static str, // "share", "listener", "dial"
    pub name: String,
    pub detail: String,
    pub target_badge: Option<&'static str>, // Some("[loopback]") or Some("[LAN]")
    pub newly_added_folder_or_lan: Option<String>,
}

/// Trust-boundary flag triggering the widened elevation gate (`@swinherd` `#6204` Q2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElevationFlag {
    TrustedSite,
    AllowLanIdentityHeaders,
    AllowSensitivePort,
    AllowLoopbackIdentityHeaders,
    AcceptIncomingSendsOnOwnerVault,
}

impl ElevationFlag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedSite => "trusted_site",
            Self::AllowLanIdentityHeaders => "allow_lan_identity_headers",
            Self::AllowSensitivePort => "allow_sensitive_port",
            Self::AllowLoopbackIdentityHeaders => "allow_loopback_identity_headers",
            Self::AcceptIncomingSendsOnOwnerVault => "accept_incoming_sends",
        }
    }
}

/// One newly introduced or retargeted security elevation requiring explicit operator approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationItem {
    pub pen_slug: String,
    pub resource: String,
    pub flag: ElevationFlag,
    pub reason: String,
    pub effective_target: String,
}

/// Complete validated Phase 0 plan for one pen ready for Phase 1–3 execution.
#[derive(Debug, Clone)]
pub struct PenPlan {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub pen_apex: String,
    pub device_pubkey: Ed25519PublicKey,
    pub desired_shares_file: LocalSharesFile,
    pub desired_streams_file: LocalStreamsFile,
    pub desired_dials_file: LocalDialsFile,
    pub desired_display_overrides: BTreeMap<String, String>,
    pub desired_port_overrides: BTreeMap<String, u16>,
    pub desired_host_entries: Vec<HostShareEntry>,
    pub desired_accept_incoming_sends: Option<bool>,
    pub accept_incoming_sends_changed: bool,
    pub shares_changed: bool,
    pub streams_changed: bool,
    pub dials_changed: bool,
    pub published_metadata_changed: bool,
    pub requires_host_active: bool,
    pub diff_items: Vec<PlanDiffItem>,
    pub elevations: Vec<ElevationItem>,
    pub info_highlights: Vec<String>,
    pub(crate) standalone_hostd: Option<StandaloneHostdInspection>,
}

impl PenPlan {
    pub fn has_any_change(&self) -> bool {
        self.accept_incoming_sends_changed
            || self.shares_changed
            || self.streams_changed
            || self.dials_changed
            || self.published_metadata_changed
    }
}

/// Complete validated Phase 0 plan across all targeted pens in deterministic sorted order.
#[derive(Debug, Clone)]
pub struct PlannedManifest {
    pub manifest_display_path: PathBuf,
    pub prune: bool,
    pub pens: Vec<PenPlan>,
}

impl PlannedManifest {
    pub fn all_elevations(&self) -> Vec<&ElevationItem> {
        self.pens.iter().flat_map(|p| p.elevations.iter()).collect()
    }

    pub fn all_info_highlights(&self) -> Vec<&str> {
        self.pens
            .iter()
            .flat_map(|p| p.info_highlights.iter().map(String::as_str))
            .collect()
    }

    pub fn has_any_change(&self) -> bool {
        self.pens.iter().any(PenPlan::has_any_change)
    }
}

/// Resolves which `pen_slug`s in `manifest` will be processed in deterministic `BTreeMap` order.
pub(crate) fn select_target_pens(
    manifest: &HogmanManifest,
    pen_filter: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    if let Some(filter) = pen_filter {
        let trimmed = filter.trim();
        validate_pen_slug(trimmed)
            .map_err(|err| anyhow::anyhow!("invalid --pen slug {:?}: {err}", trimmed))?;
        if !manifest.pens.contains_key(trimmed) {
            let available: Vec<&str> = manifest.pens.keys().map(String::as_str).collect();
            if available.is_empty() {
                bail!("pen '{trimmed}' is not present in hogman.toml (manifest declares no pens)");
            }
            bail!(
                "pen '{trimmed}' is not present in hogman.toml (declared pens: {})",
                available.join(", ")
            );
        }
        return Ok(vec![trimmed.to_owned()]);
    }

    if manifest.pens.is_empty() {
        bail!("hogman.toml declares no pens under [pens.<pen_slug>]");
    }

    let mut selected = Vec::with_capacity(manifest.pens.len());
    for slug in manifest.pens.keys() {
        validate_pen_slug(slug)
            .map_err(|err| anyhow::anyhow!("invalid pen slug {:?} in hogman.toml: {err}", slug))?;
        selected.push(slug.clone());
    }
    Ok(selected)
}

/// Synthesizes and fully validates the Phase 0 desired state, diffs, elevations, and
/// `hostd.json` / standalone mode gates for one pen.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_and_validate_pen_plan(
    state_dir: &Path,
    rec: &PenClientRecord,
    authority_state: &AuthorityState,
    pen_manifest: &PenManifest,
    prune: bool,
    ipc_active: bool,
    other_pens_dial_binds: &HashSet<DialBindTarget>,
    other_pens_dial_count: usize,
) -> anyhow::Result<PenPlan> {
    let pen_slug = rec.pen_slug.clone();
    let group_id = rec.group_id;
    let pen_apex = rec.pen_apex.clone();
    let device_pubkey = rec.device_pubkey;

    let shares_path = default_shares_file_path(state_dir, &group_id);
    let streams_path = default_streams_file_path(state_dir, &group_id);
    let dials_path = default_dials_file_path(state_dir, &group_id);
    let pid_path = default_hostd_pid_path(&shares_path);
    let cert_status_path = default_cert_status_path(&shares_path);

    let existing_shares_file = load_local_shares_file_optional(&shares_path)?.unwrap_or_else(|| {
        LocalSharesFile::empty(Some(pen_slug.clone()))
    });
    let existing_streams_file =
        LocalStreamsFile::load_from_file_optional(&streams_path)?.unwrap_or_default();
    let existing_dials_file =
        LocalDialsFile::load_from_file_optional(&dials_path)?.unwrap_or_default();

    let (existing_display_overrides, existing_port_overrides) =
        collect_existing_host_overrides(rec);

    let existing_shares_map: BTreeMap<String, LocalShareSpec> = existing_shares_file
        .shares
        .iter()
        .cloned()
        .map(|s| (s.slug.clone(), s))
        .collect();
    let existing_streams_map: BTreeMap<String, LocalStreamSpec> = existing_streams_file
        .streams
        .iter()
        .cloned()
        .map(|s| (s.service.clone(), s))
        .collect();
    let existing_dials_map: BTreeMap<String, LocalDialSpec> = existing_dials_file
        .dials
        .iter()
        .cloned()
        .map(|d| (d.name.clone(), d))
        .collect();

    // 1. Build base maps (empty on --prune; cloned from current on-disk state in additive mode).
    let mut next_shares_map = if prune {
        BTreeMap::new()
    } else {
        existing_shares_map.clone()
    };
    let mut next_streams_map = if prune {
        BTreeMap::new()
    } else {
        existing_streams_map.clone()
    };
    let mut next_dials_map = if prune {
        BTreeMap::new()
    } else {
        existing_dials_map.clone()
    };
    let mut next_display_overrides = if prune {
        BTreeMap::new()
    } else {
        existing_display_overrides.clone()
    };
    let mut next_port_overrides = if prune {
        BTreeMap::new()
    } else {
        existing_port_overrides.clone()
    };

    // 2. Build static DialGuard (forbidding state_dir / keys / system prefixes) + folder roots.
    let mut unix_prefixes = vec![state_dir.to_path_buf(), state_dir.join("keys")];
    if let Ok(canon) = std::fs::canonicalize(state_dir)
        && !unix_prefixes.contains(&canon)
    {
        unix_prefixes.push(canon);
    }
    let temp_dial_guard = DialGuard::new().with_forbidden_unix_prefixes(unix_prefixes);
    let mut temp_unix_guards = Vec::new();
    for bind in other_pens_dial_binds {
        match bind {
            DialBindTarget::Tcp(addr) => temp_dial_guard.add_forbidden_port(addr.port()),
            DialBindTarget::Unix(path) => {
                temp_unix_guards.push(temp_dial_guard.register_forbidden_unix_path(path.clone()));
            }
        }
    }

    // 3. Validate and synthesize manifest dials FIRST (`RT-5`: dials enter temp_dial_guard
    //    before listeners & shares are validated).
    let mut dial_peer_labels: BTreeMap<String, String> = BTreeMap::new();
    for (dial_name, entry) in &pen_manifest.dials {
        let (spec, resolved_peer_label) = synthesize_dial_spec(
            &pen_slug,
            dial_name,
            entry,
            authority_state,
            rec.directory.as_ref(),
            &device_pubkey,
            &temp_dial_guard,
        )?;
        #[cfg(unix)]
        if let Some(ref uds_str) = spec.bind_unix {
            let is_same_dial_same_uds = existing_dials_map
                .get(dial_name)
                .is_some_and(|prev| prev.bind_unix.as_deref() == Some(uds_str.as_str()));
            validate_persist_dial_unix_bind_target(Path::new(uds_str), is_same_dial_same_uds)?;
        }
        dial_peer_labels.insert(dial_name.clone(), resolved_peer_label);
        next_dials_map.insert(dial_name.clone(), spec);
    }

    let desired_dials_vec: Vec<LocalDialSpec> = next_dials_map.values().cloned().collect();
    if desired_dials_vec.len() > MAX_PERSISTENT_DIALS_PER_PEN {
        bail!(
            "pen '{pen_slug}': persistent dial count {} exceeds maximum ({MAX_PERSISTENT_DIALS_PER_PEN}) per pen",
            desired_dials_vec.len()
        );
    }
    if other_pens_dial_count.saturating_add(desired_dials_vec.len()) > MAX_PERSISTENT_DIALS_TOTAL {
        bail!(
            "pen '{pen_slug}': total persistent dials ({} in other pens + {}) exceeds host cap ({MAX_PERSISTENT_DIALS_TOTAL})",
            other_pens_dial_count,
            desired_dials_vec.len()
        );
    }
    let desired_dials_file = LocalDialsFile::new(desired_dials_vec);
    let validated_dials = desired_dials_file.validate_entries(&device_pubkey, &temp_dial_guard)?;
    for vd in &validated_dials {
        if other_pens_dial_binds.contains(&vd.bind) {
            bail!(
                "pen '{pen_slug}' dial '{}': bind target {} is already claimed by a dial in another pen",
                vd.name,
                vd.bind.display_string()
            );
        }
        match &vd.bind {
            DialBindTarget::Tcp(addr) => temp_dial_guard.add_forbidden_port(addr.port()),
            DialBindTarget::Unix(path) => {
                let g = temp_dial_guard
                    .try_register_forbidden_unix_path(path.clone())
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "pen '{pen_slug}' dial '{}': bind_unix collision: {err}",
                            vd.name
                        )
                    })?;
                temp_unix_guards.push(g);
            }
        }
    }
    let dials_json_len = serde_json::to_vec_pretty(&desired_dials_file)?.len() as u64;
    if dials_json_len > MAX_LOCAL_DIALS_FILE_BYTES {
        bail!(
            "pen '{pen_slug}': serialized dials.json size {dials_json_len} exceeds {MAX_LOCAL_DIALS_FILE_BYTES} bytes"
        );
    }

    // 4. Validate and synthesize manifest listeners (`streams`).
    let mut listener_peer_labels: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (service_slug, entry) in &pen_manifest.listeners {
        let (spec, peer_labels) = synthesize_listener_spec(
            &pen_slug,
            service_slug,
            entry,
            authority_state,
            rec.directory.as_ref(),
        )?;
        listener_peer_labels.insert(service_slug.clone(), peer_labels);
        next_streams_map.insert(service_slug.clone(), spec);
    }

    let desired_streams_vec: Vec<LocalStreamSpec> = next_streams_map.values().cloned().collect();
    if desired_streams_vec.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
        bail!(
            "pen '{pen_slug}': persistent listener count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
            desired_streams_vec.len()
        );
    }
    let desired_streams_file = LocalStreamsFile::new(desired_streams_vec);
    let _validated_streams = desired_streams_file.to_stream_service_specs(&temp_dial_guard, false)?;
    let streams_json_len = serde_json::to_vec_pretty(&desired_streams_file)?.len() as u64;
    if streams_json_len > MAX_LOCAL_STREAMS_FILE_BYTES {
        bail!(
            "pen '{pen_slug}': serialized streams.json size {streams_json_len} exceeds {MAX_LOCAL_STREAMS_FILE_BYTES} bytes"
        );
    }

    // 5. Build TargetValidationPolicy and validate/synthesize manifest shares.
    let mut forbidden_folder_roots = vec![state_dir.to_path_buf(), state_dir.join("keys")];
    for file_path in [&shares_path, &cert_status_path, &pid_path] {
        if let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            forbidden_folder_roots.push(parent.to_path_buf());
        }
    }
    let policy =
        TargetValidationPolicy::with_forbidden_self_ports(temp_dial_guard.snapshot_forbidden_ports())
            .with_forbidden_folder_roots(forbidden_folder_roots);

    let mut manifest_allow_lan_identity: BTreeMap<String, bool> = BTreeMap::new();
    for (share_slug, entry) in &pen_manifest.shares {
        let (spec, display_name_opt, explicit_game_port_opt, allow_lan_identity) =
            synthesize_share_spec(&pen_slug, &pen_apex, share_slug, entry, &policy)?;
        manifest_allow_lan_identity.insert(share_slug.clone(), allow_lan_identity);
        next_shares_map.insert(share_slug.clone(), spec);
        if let Some(dn) = display_name_opt {
            next_display_overrides.insert(share_slug.clone(), dn);
        } else {
            next_display_overrides.remove(share_slug);
        }
        if let Some(p) = explicit_game_port_opt {
            next_port_overrides.insert(share_slug.clone(), p);
        } else {
            next_port_overrides.remove(share_slug);
        }
    }

    // Check share <-> listener slug collision.
    for slug in next_shares_map.keys() {
        if next_streams_map.contains_key(slug) {
            bail!(
                "pen '{pen_slug}': slug '{slug}' collides between [pens.{pen_slug}.shares.{slug}] and [pens.{pen_slug}.listeners.{slug}]"
            );
        }
    }

    let desired_shares_vec: Vec<LocalShareSpec> = next_shares_map.values().cloned().collect();
    let desired_shares_file = LocalSharesFile::new(Some(pen_slug.clone()), desired_shares_vec);
    let _validated_shares = desired_shares_file.to_share_configs(&pen_apex, &policy)?;
    let shares_json_len = serde_json::to_vec_pretty(&desired_shares_file)?.len() as u64;
    if shares_json_len > MAX_LOCAL_SHARES_FILE_BYTES {
        bail!(
            "pen '{pen_slug}': serialized shares.json size {shares_json_len} exceeds {MAX_LOCAL_SHARES_FILE_BYTES} bytes"
        );
    }

    // 6. Synthesize merged `HostShareEntry` vec and enforce HOST_SHARES_MAX_ENTRIES / MAX_BYTES.
    let desired_host_entries = build_merged_host_share_entries(
        Some(&desired_shares_file),
        Some(&desired_streams_file),
        &next_display_overrides,
        &next_port_overrides,
    )?;
    if desired_host_entries.len() > HOST_SHARES_MAX_ENTRIES {
        bail!(
            "pen '{pen_slug}': total shares + listeners ({}) exceeds HOST_SHARES_MAX_ENTRIES ({HOST_SHARES_MAX_ENTRIES})",
            desired_host_entries.len()
        );
    }
    let probe_payload = HostSharesPayload {
        group_id,
        host_pubkey: device_pubkey,
        gmk_epoch: authority_state.gmk_epoch(),
        shares_seq: 1,
        shares: desired_host_entries.clone(),
    };
    let cbor_len = probe_payload.to_canonical_cbor()?.len();
    if cbor_len > HOST_SHARES_MAX_BYTES {
        bail!(
            "pen '{pen_slug}': encoded SignedHostShares payload ({cbor_len} bytes) exceeds HOST_SHARES_MAX_BYTES ({HOST_SHARES_MAX_BYTES} bytes)"
        );
    }

    // 7. Compute per-resource diffs, informational highlights, and widened elevations.
    let mut diff_items = Vec::new();
    let mut info_highlights = Vec::new();
    let mut elevations = Vec::new();

    // Shares diff + elevations + folder/LAN banner.
    let all_share_slugs: BTreeSet<String> = existing_shares_map
        .keys()
        .chain(next_shares_map.keys())
        .cloned()
        .collect();
    let mut shares_changed = false;
    for slug in all_share_slugs {
        let prev = existing_shares_map.get(&slug);
        let next = next_shares_map.get(&slug);
        match (prev, next) {
            (None, Some(ns)) => {
                shares_changed = true;
                let (detail, badge, highlight) = describe_share_for_plan(
                    &pen_slug,
                    ns,
                    next_display_overrides.get(&slug).map(String::as_str),
                    next_port_overrides.get(&slug).copied(),
                    true,
                );
                if let Some(ref h) = highlight {
                    info_highlights.push(h.clone());
                }
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Add,
                    category: "share",
                    name: slug.clone(),
                    detail,
                    target_badge: badge,
                    newly_added_folder_or_lan: highlight,
                });
                check_share_elevations(
                    &pen_slug,
                    None,
                    ns,
                    manifest_allow_lan_identity.get(&slug).copied().unwrap_or(false),
                    &mut elevations,
                );
            }
            (Some(_), None) => {
                shares_changed = true;
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "share",
                    name: slug.clone(),
                    detail: "removed (--prune)".to_owned(),
                    target_badge: None,
                    newly_added_folder_or_lan: None,
                });
            }
            (Some(ps), Some(ns)) => {
                let prev_dn = existing_display_overrides.get(&slug);
                let next_dn = next_display_overrides.get(&slug);
                let prev_port = existing_port_overrides.get(&slug);
                let next_port = next_port_overrides.get(&slug);
                let mut ps_norm = ps.clone();
                if ps_norm.fqdn.is_none() {
                    ps_norm.fqdn = ns.fqdn.clone();
                }
                if ps_norm.forwarded_headers == Some(true) {
                    ps_norm.forwarded_headers = None;
                }
                let spec_changed = ps_norm != *ns;
                let meta_changed = prev_dn != next_dn || prev_port != next_port;
                if spec_changed {
                    shares_changed = true;
                }
                let op = if spec_changed || meta_changed {
                    PlanDiffOp::Update
                } else {
                    PlanDiffOp::Unchanged
                };
                let (detail, badge, _) = describe_share_for_plan(
                    &pen_slug,
                    ns,
                    next_dn.map(String::as_str),
                    next_port.copied(),
                    false,
                );
                diff_items.push(PlanDiffItem {
                    op,
                    category: "share",
                    name: slug.clone(),
                    detail,
                    target_badge: badge,
                    newly_added_folder_or_lan: None,
                });
                check_share_elevations(
                    &pen_slug,
                    Some(ps),
                    ns,
                    manifest_allow_lan_identity
                        .get(&slug)
                        .copied()
                        .unwrap_or_else(|| share_uses_lan_identity_headers(ns)),
                    &mut elevations,
                );
            }
            (None, None) => {}
        }
    }

    // Listeners diff + widened elevations (target, allow_peers expansion, allow_relay false -> true).
    let all_stream_slugs: BTreeSet<String> = existing_streams_map
        .keys()
        .chain(next_streams_map.keys())
        .cloned()
        .collect();
    let mut streams_changed = false;
    for service in all_stream_slugs {
        let prev = existing_streams_map.get(&service);
        let next = next_streams_map.get(&service);
        match (prev, next) {
            (None, Some(ns)) => {
                streams_changed = true;
                let peers_desc = format_listener_peers_for_plan(
                    ns,
                    listener_peer_labels.get(&service).map(Vec::as_slice),
                    rec.directory.as_ref(),
                );
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Add,
                    category: "listener",
                    name: service.clone(),
                    detail: format!("{} peers=[{peers_desc}]", format_stream_target(ns)),
                    target_badge: if ns.target_tcp.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
                    newly_added_folder_or_lan: None,
                });
                check_listener_elevations(&pen_slug, None, ns, &mut elevations);
            }
            (Some(_), None) => {
                streams_changed = true;
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "listener",
                    name: service.clone(),
                    detail: "removed (--prune)".to_owned(),
                    target_badge: None,
                    newly_added_folder_or_lan: None,
                });
            }
            (Some(ps), Some(ns)) => {
                let changed = ps != ns;
                if changed {
                    streams_changed = true;
                }
                let peers_desc = format_listener_peers_for_plan(
                    ns,
                    listener_peer_labels.get(&service).map(Vec::as_slice),
                    rec.directory.as_ref(),
                );
                diff_items.push(PlanDiffItem {
                    op: if changed {
                        PlanDiffOp::Update
                    } else {
                        PlanDiffOp::Unchanged
                    },
                    category: "listener",
                    name: service.clone(),
                    detail: format!("{} peers=[{peers_desc}]", format_stream_target(ns)),
                    target_badge: if ns.target_tcp.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
                    newly_added_folder_or_lan: None,
                });
                check_listener_elevations(&pen_slug, Some(ps), ns, &mut elevations);
            }
            (None, None) => {}
        }
    }

    // Dials diff.
    let all_dial_names: BTreeSet<String> = existing_dials_map
        .keys()
        .chain(next_dials_map.keys())
        .cloned()
        .collect();
    let mut dials_changed = false;
    for dial_name in all_dial_names {
        let prev = existing_dials_map.get(&dial_name);
        let next = next_dials_map.get(&dial_name);
        match (prev, next) {
            (None, Some(nd)) => {
                dials_changed = true;
                let peer_label = dial_peer_labels
                    .get(&dial_name)
                    .cloned()
                    .unwrap_or_else(|| format_peer_for_plan(&nd.peer_id, rec.directory.as_ref()));
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Add,
                    category: "dial",
                    name: dial_name.clone(),
                    detail: format!(
                        "{} -> {} service={}",
                        format_dial_bind(nd),
                        peer_label,
                        nd.service
                    ),
                    target_badge: if nd.bind_tcp.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
                    newly_added_folder_or_lan: None,
                });
            }
            (Some(_), None) => {
                dials_changed = true;
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "dial",
                    name: dial_name.clone(),
                    detail: "removed (--prune)".to_owned(),
                    target_badge: None,
                    newly_added_folder_or_lan: None,
                });
            }
            (Some(pd), Some(nd)) => {
                let changed = pd != nd;
                if changed {
                    dials_changed = true;
                }
                let peer_label = dial_peer_labels
                    .get(&dial_name)
                    .cloned()
                    .unwrap_or_else(|| format_peer_for_plan(&nd.peer_id, rec.directory.as_ref()));
                diff_items.push(PlanDiffItem {
                    op: if changed {
                        PlanDiffOp::Update
                    } else {
                        PlanDiffOp::Unchanged
                    },
                    category: "dial",
                    name: dial_name.clone(),
                    detail: format!(
                        "{} -> {} service={}",
                        format_dial_bind(nd),
                        peer_label,
                        nd.service
                    ),
                    target_badge: if nd.bind_tcp.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
                    newly_added_folder_or_lan: None,
                });
            }
            (None, None) => {}
        }
    }

    // Persistent `accept_incoming_sends` diff & owner-vault elevation gate (`@swinherd` `#6272` Must-Fix #1).
    let desired_accept_incoming_sends = match pen_manifest.accept_incoming_sends {
        Some(v) => Some(v),
        None if prune => Some(false),
        None => None,
    };
    let accept_incoming_sends_changed = desired_accept_incoming_sends
        .is_some_and(|desired| desired != rec.accept_incoming_sends);
    if let Some(desired) = desired_accept_incoming_sends {
        if accept_incoming_sends_changed {
            diff_items.push(PlanDiffItem {
                op: PlanDiffOp::Update,
                category: "send",
                name: "accept_incoming_sends".to_owned(),
                detail: format!("{} -> {desired}", rec.accept_incoming_sends),
                target_badge: None,
                newly_added_folder_or_lan: None,
            });
            if !rec.accept_incoming_sends
                && desired
                && (rec.owner_vault_sealed
                    || pen_has_local_owner_custody_files(state_dir, &group_id))
            {
                elevations.push(ElevationItem {
                    pen_slug: pen_slug.clone(),
                    resource: "pen:accept_incoming_sends".to_owned(),
                    flag: ElevationFlag::AcceptIncomingSendsOnOwnerVault,
                    reason: "enabling persistent ALPN_SEND (false -> true) on a device holding an HGO1 owner vault exposes an always-on inbound QUIC listener".to_owned(),
                    effective_target: "accept_incoming_sends = true".to_owned(),
                });
            }
        } else if pen_manifest.accept_incoming_sends.is_some() {
            diff_items.push(PlanDiffItem {
                op: PlanDiffOp::Unchanged,
                category: "send",
                name: "accept_incoming_sends".to_owned(),
                detail: format!("{desired}"),
                target_badge: None,
                newly_added_folder_or_lan: None,
            });
        }
    }

    // 8. Check whether published SignedHostShares metadata differs from cached published state.
    let current_gmk_epoch = authority_state.gmk_epoch();
    let cached_entries = rec.cached_host_shares.get(&device_pubkey);
    let pinned_same_epoch = rec
        .host_shares_pins
        .get(&device_pubkey)
        .is_some_and(|(ep, _)| *ep == current_gmk_epoch);
    let requires_host_active = !desired_shares_file.shares.is_empty()
        || !desired_streams_file.streams.is_empty()
        || shares_changed
        || streams_changed;
    let published_metadata_changed = if !requires_host_active {
        false
    } else {
        !(pinned_same_epoch && cached_entries.is_some_and(|e| e == &desired_host_entries))
    };

    // 9. Standalone hogman-hostd effective mode file & hostd.json gate (`@swinherd` `#6211`).
    let hostd_inspection = inspect_pen_hostd_constraints(state_dir, rec, ipc_active)?;
    let shares_or_listeners_changed =
        shares_changed || streams_changed || published_metadata_changed;

    if let Some(ref live) = hostd_inspection.standalone_hostd {
        match &live.mode {
            Err(reason) => {
                if shares_or_listeners_changed {
                    bail!(
                        "pen '{pen_slug}': standalone hogman-hostd is running (PID {}) but effective runtime mode file '{}' is missing or unreadable ({reason}); refusing shares/listeners changes (dials-only changes are still allowed)",
                        live.pid,
                        live.mode_path.display()
                    );
                }
            }
            Ok(mode) if mode.sealed_sidecar => {
                enforce_sealed_sidecar_rejections(
                    &pen_slug,
                    &desired_shares_file,
                    &desired_streams_file,
                    &format!("standalone hogman-hostd mode file '{}'", live.mode_path.display()),
                )?;
            }
            Ok(_) => {}
        }
    }
    if hostd_inspection.hostd_json_sealed_sidecar {
        let src = hostd_inspection
            .hostd_json_path
            .as_ref()
            .map(|p| format!("hostd config '{}'", p.display()))
            .unwrap_or_else(|| "hostd.json".to_owned());
        enforce_sealed_sidecar_rejections(
            &pen_slug,
            &desired_shares_file,
            &desired_streams_file,
            &src,
        )?;
    }
    if (hostd_inspection.hostd_json_inline_unix_shares || hostd_inspection.hostd_json_inline_shares)
        && (!desired_shares_file.shares.is_empty() || shares_changed)
    {
        let cfg_disp = hostd_inspection
            .hostd_json_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "hostd.json".to_owned());
        bail!(
            "pen '{pen_slug}': '{cfg_disp}' defines inline shares (such as UnixSocket shares) that hogman.toml / hogman apply cannot manage cleanly"
        );
    }

    drop(temp_unix_guards);
    Ok(PenPlan {
        pen_slug,
        group_id,
        pen_apex,
        device_pubkey,
        desired_shares_file,
        desired_streams_file,
        desired_dials_file,
        desired_display_overrides: next_display_overrides,
        desired_port_overrides: next_port_overrides,
        desired_host_entries,
        desired_accept_incoming_sends,
        accept_incoming_sends_changed,
        shares_changed,
        streams_changed,
        dials_changed,
        published_metadata_changed,
        requires_host_active,
        diff_items,
        elevations,
        info_highlights,
        standalone_hostd: hostd_inspection.standalone_hostd,
    })
}

fn enforce_sealed_sidecar_rejections(
    pen_slug: &str,
    shares: &LocalSharesFile,
    streams: &LocalStreamsFile,
    source_desc: &str,
) -> anyhow::Result<()> {
    if let Some(first_share) = shares.shares.first() {
        bail!(
            "pen '{pen_slug}': {source_desc} has sealed_sidecar = true; web/folder/game share '{}' is forbidden in sealed sidecar mode",
            first_share.slug
        );
    }
    for stream in &streams.streams {
        if let Some(tcp) = stream.target_tcp {
            bail!(
                "pen '{pen_slug}': {source_desc} has sealed_sidecar = true; TCP-target listener '{}' ({tcp}) is forbidden in sealed sidecar mode (only Unix socket targets are permitted)",
                stream.service
            );
        }
    }
    Ok(())
}

fn synthesize_share_spec(
    pen_slug: &str,
    pen_apex: &str,
    share_slug: &str,
    entry: &ShareManifestEntry,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<(LocalShareSpec, Option<String>, Option<u16>, bool)> {
    validate_share_slug(share_slug).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid share slug {share_slug:?}: {err}")
    })?;
    if let Some(ref dn) = entry.display_name {
        validate_directory_display_str("host_share.display_name", dn)?;
    }

    let label = ShareLabel::new(share_slug, pen_slug)?;
    let fqdn = label.to_fqdn(pen_apex)?;

    match entry.kind {
        ShareKindManifest::Web => {
            if entry.path.is_some()
                || entry.allow_directory_listing.is_some()
                || entry.download_only.is_some()
                || entry.trusted_site.is_some()
                || entry.proto.is_some()
                || entry.default_port.is_some()
            {
                bail!(
                    "pen '{pen_slug}' web share '{share_slug}' must not set folder or game fields (path, allow_directory_listing, download_only, trusted_site, proto, default_port)"
                );
            }
            let raw_target = entry.target.as_deref().ok_or_else(|| {
                anyhow::anyhow!("pen '{pen_slug}' web share '{share_slug}' requires 'target'")
            })?;
            let parsed_url = validate_web_target(raw_target, policy)?;
            let identity_headers = entry.identity_headers.unwrap_or(false);
            let allow_lan_identity_headers = entry.allow_lan_identity_headers.unwrap_or(false);
            validate_identity_headers_for_web_url(
                &parsed_url,
                identity_headers,
                allow_lan_identity_headers,
            )?;

            if let Some(ref ca_pem) = entry.upstream_ca_pem {
                validate_manifest_absolute_path(
                    &format!("pens.{pen_slug}.shares.{share_slug}.upstream_ca_pem"),
                    ca_pem,
                )?;
            }
            if parsed_url.scheme() == "https" {
                if let Some(ref pin) = entry.upstream_cert_sha256 {
                    parse_spki_sha256_pin(pin)?;
                }
            } else if entry.upstream_ca_pem.is_some()
                || entry.upstream_cert_sha256.is_some()
                || entry.upstream_server_name.is_some()
            {
                bail!(
                    "pen '{pen_slug}' http:// web share '{share_slug}' must not set HTTPS-only TLS fields (upstream_ca_pem, upstream_cert_sha256, upstream_server_name)"
                );
            }

            let spec = LocalShareSpec {
                slug: share_slug.to_owned(),
                fqdn: Some(fqdn),
                kind: LocalShareKind::Web,
                upstream_url: Some(parsed_url.to_string()),
                upstream_host: entry.upstream_host.clone(),
                upstream_ca_pem: entry.upstream_ca_pem.as_ref().map(PathBuf::from),
                upstream_cert_sha256: entry.upstream_cert_sha256.clone(),
                upstream_server_name: entry.upstream_server_name.clone(),
                root_dir: None,
                allow_directory_listing: false,
                download_only: false,
                trusted_site: false,
                game_proto: None,
                backend_addr: None,
                identity_headers: IdentityHeaderConfig {
                    enabled: identity_headers,
                },
                set_cookie_guard: entry
                    .set_cookie_guard
                    .map(SetCookieGuardMode::from)
                    .unwrap_or(SetCookieGuardMode::Strip),
                direct_only: entry.direct_only.unwrap_or(false),
                forwarded_headers: match entry.forwarded_headers {
                    Some(false) => Some(false),
                    None | Some(true) => None,
                },
            };
            Ok((
                spec,
                entry.display_name.clone(),
                None,
                allow_lan_identity_headers,
            ))
        }
        ShareKindManifest::Folder => {
            if entry.forwarded_headers.is_some() {
                bail!(
                    "pen '{pen_slug}' folder share '{share_slug}': forwarded_headers is only valid on web shares"
                );
            }
            if entry.target.is_some()
                || entry.upstream_host.is_some()
                || entry.upstream_ca_pem.is_some()
                || entry.upstream_cert_sha256.is_some()
                || entry.upstream_server_name.is_some()
                || entry.identity_headers.is_some()
                || entry.allow_lan_identity_headers.is_some()
                || entry.set_cookie_guard.is_some()
                || entry.proto.is_some()
                || entry.default_port.is_some()
            {
                bail!(
                    "pen '{pen_slug}' folder share '{share_slug}' must not set web or game fields"
                );
            }
            let raw_path = entry.path.as_deref().ok_or_else(|| {
                anyhow::anyhow!("pen '{pen_slug}' folder share '{share_slug}' requires 'path'")
            })?;
            validate_manifest_absolute_path(
                &format!("pens.{pen_slug}.shares.{share_slug}.path"),
                raw_path,
            )?;
            let download_only = entry.download_only.unwrap_or(false);
            let trusted_site = entry.trusted_site.unwrap_or(false);
            if download_only && trusted_site {
                bail!(
                    "pen '{pen_slug}' folder share '{share_slug}' cannot enable both download_only and trusted_site"
                );
            }
            let allow_directory_listing = entry.allow_directory_listing.unwrap_or(true);
            let validated_dir = validate_folder_target(Path::new(raw_path), policy)?;
            let spec = LocalShareSpec {
                slug: share_slug.to_owned(),
                fqdn: Some(fqdn),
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
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: entry.direct_only.unwrap_or(false),
                forwarded_headers: None,
            };
            Ok((spec, entry.display_name.clone(), None, false))
        }
        ShareKindManifest::Game => {
            if entry.direct_only.is_some() {
                bail!(
                    "pen '{pen_slug}' game share '{share_slug}': direct_only is forbidden on game shares (game shares are already direct-only)"
                );
            }
            if entry.forwarded_headers.is_some() {
                bail!(
                    "pen '{pen_slug}' game share '{share_slug}': forwarded_headers is only valid on web shares"
                );
            }
            if entry.path.is_some()
                || entry.allow_directory_listing.is_some()
                || entry.download_only.is_some()
                || entry.trusted_site.is_some()
                || entry.upstream_host.is_some()
                || entry.upstream_ca_pem.is_some()
                || entry.upstream_cert_sha256.is_some()
                || entry.upstream_server_name.is_some()
                || entry.identity_headers.is_some()
                || entry.allow_lan_identity_headers.is_some()
                || entry.set_cookie_guard.is_some()
            {
                bail!(
                    "pen '{pen_slug}' game share '{share_slug}' must not set web or folder fields"
                );
            }
            let raw_proto = entry.proto.as_deref().ok_or_else(|| {
                anyhow::anyhow!("pen '{pen_slug}' game share '{share_slug}' requires 'proto'")
            })?;
            let proto = GameProtocol::parse_strict(raw_proto).map_err(|err| {
                anyhow::anyhow!("pen '{pen_slug}' game share '{share_slug}' invalid proto: {err}")
            })?;
            let raw_target = entry.target.as_deref().ok_or_else(|| {
                anyhow::anyhow!("pen '{pen_slug}' game share '{share_slug}' requires 'target'")
            })?;
            let (_validated_proto, validated_addr) =
                validate_game_target(proto.as_str(), raw_target, policy)?;
            let explicit_port = match entry.default_port {
                Some(p) => {
                    validate_game_port(p)?;
                    Some(p)
                }
                None => Some(validated_addr.port()),
            };
            let spec = LocalShareSpec {
                slug: share_slug.to_owned(),
                fqdn: Some(fqdn),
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
                game_proto: Some(proto.as_str().to_owned()),
                backend_addr: Some(validated_addr.to_string()),
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            };
            Ok((spec, entry.display_name.clone(), explicit_port, false))
        }
    }
}

fn synthesize_listener_spec(
    pen_slug: &str,
    service_slug: &str,
    entry: &ListenerManifestEntry,
    authority_state: &AuthorityState,
    directory: Option<&hogman_dag::DirectorySnapshot>,
) -> anyhow::Result<(LocalStreamSpec, Vec<String>)> {
    validate_share_slug(service_slug).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid listener slug {service_slug:?}: {err}")
    })?;

    let (target_tcp, target_unix) = match (&entry.target, &entry.target_unix) {
        (Some(raw_tcp), None) => {
            let parsed: SocketAddr = raw_tcp.trim().parse().map_err(|err| {
                anyhow::anyhow!(
                    "pen '{pen_slug}' listener '{service_slug}' invalid loopback TCP target {raw_tcp:?}: {err}"
                )
            })?;
            let canonical_ip = unmap_ip(parsed.ip());
            if !canonical_ip.is_loopback() {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}' target {raw_tcp:?} must be loopback (127.0.0.1:<port> or [::1]:<port>)"
                );
            }
            (Some(SocketAddr::new(canonical_ip, parsed.port())), None)
        }
        (None, Some(raw_unix)) => {
            validate_manifest_absolute_path(
                &format!("pens.{pen_slug}.listeners.{service_slug}.target_unix"),
                raw_unix,
            )?;
            if entry.allow_sensitive_port {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}': allow_sensitive_port is only valid with TCP 'target', not 'target_unix'"
                );
            }
            if entry.allow_loopback_identity_headers {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}': allow_loopback_identity_headers is only valid with TCP 'target', not 'target_unix'"
                );
            }
            (None, Some(raw_unix.clone()))
        }
        (Some(_), Some(_)) => {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}' must set exactly one of 'target' or 'target_unix', not both"
            );
        }
        (None, None) => {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}' must set either 'target' or 'target_unix'"
            );
        }
    };

    if entry.allow_loopback_identity_headers && !entry.http_identity {
        bail!(
            "pen '{pen_slug}' listener '{service_slug}': allow_loopback_identity_headers requires http_identity = true"
        );
    }
    if entry.max_streams_per_peer > entry.max_concurrent_streams {
        bail!(
            "pen '{pen_slug}' listener '{service_slug}': max_streams_per_peer ({}) cannot exceed max_concurrent_streams ({})",
            entry.max_streams_per_peer,
            entry.max_concurrent_streams
        );
    }
    if entry.allow_peers.is_empty() {
        bail!(
            "pen '{pen_slug}' listener '{service_slug}': allow_peers must contain at least one peer"
        );
    }

    let mut peer_hex_set = BTreeSet::new();
    let mut peer_labels = Vec::new();
    for raw_peer in &entry.allow_peers {
        if raw_peer.trim() == "*" {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': wildcard '*' is forbidden in allow_peers"
            );
        }
        let resolved = resolve_stream_peer_arg(authority_state, directory, raw_peer, false)?;
        let hex = resolved.peer_id.to_hex();
        if peer_hex_set.insert(hex.clone()) {
            let short = &hex[..12];
            let label = match (&resolved.handle, &resolved.device_name) {
                (Some(h), Some(d)) => format!("@{h}/{d} ({short})"),
                _ => short.to_owned(),
            };
            peer_labels.push(label);
        }
    }
    peer_labels.sort();

    let spec = LocalStreamSpec {
        service: service_slug.to_owned(),
        target_tcp,
        target_unix,
        allowed_peers: peer_hex_set.into_iter().collect(),
        http_identity: entry.http_identity,
        allow_loopback_identity_headers: entry.allow_loopback_identity_headers,
        allow_relay: entry.allow_relay,
        allow_sensitive_port: entry.allow_sensitive_port,
        max_concurrent_streams: entry.max_concurrent_streams,
        max_streams_per_peer: entry.max_streams_per_peer,
        max_body_bytes: entry.max_body_bytes,
        upstream_response_header_timeout_secs: entry.response_header_timeout_secs,
        log_requests: entry.log_requests,
    };
    Ok((spec, peer_labels))
}

fn synthesize_dial_spec(
    pen_slug: &str,
    dial_name: &str,
    entry: &DialManifestEntry,
    authority_state: &AuthorityState,
    directory: Option<&hogman_dag::DirectorySnapshot>,
    own_device_pubkey: &Ed25519PublicKey,
    dial_guard: &DialGuard,
) -> anyhow::Result<(LocalDialSpec, String)> {
    validate_stream_service_slug(dial_name).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid dial name {dial_name:?}: {err}")
    })?;
    validate_stream_service_slug(&entry.service).map_err(|err| {
        anyhow::anyhow!(
            "pen '{pen_slug}' dial '{dial_name}' invalid service slug {:?}: {err}",
            entry.service
        )
    })?;

    let resolved_peer = resolve_stream_peer_arg(authority_state, directory, &entry.peer, true)?;
    let peer_hex = resolved_peer.peer_id.to_hex();
    let short = &peer_hex[..12];
    let peer_label = match (&resolved_peer.handle, &resolved_peer.device_name) {
        (Some(h), Some(d)) => format!("@{h}/{d} ({short})"),
        _ => short.to_owned(),
    };

    let (bind_tcp, bind_unix) = match (&entry.bind, &entry.bind_unix) {
        (Some(raw_tcp), None) => {
            let parsed: SocketAddr = raw_tcp.trim().parse().map_err(|err| {
                anyhow::anyhow!(
                    "pen '{pen_slug}' dial '{dial_name}' invalid bind address {raw_tcp:?}: {err}"
                )
            })?;
            let canonical_ip = unmap_ip(parsed.ip());
            (Some(SocketAddr::new(canonical_ip, parsed.port())), None)
        }
        (None, Some(raw_unix)) => {
            validate_manifest_absolute_path(
                &format!("pens.{pen_slug}.dials.{dial_name}.bind_unix"),
                raw_unix,
            )?;
            (None, Some(raw_unix.clone()))
        }
        (Some(_), Some(_)) => {
            bail!(
                "pen '{pen_slug}' dial '{dial_name}' must set exactly one of 'bind' or 'bind_unix', not both"
            );
        }
        (None, None) => {
            bail!(
                "pen '{pen_slug}' dial '{dial_name}' must set either 'bind' or 'bind_unix'"
            );
        }
    };

    let spec = LocalDialSpec {
        name: dial_name.to_owned(),
        service: entry.service.clone(),
        peer_id: peer_hex,
        bind_tcp,
        bind_unix,
        http_mode: entry.http,
        allow_relay: entry.allow_relay,
    };
    let _ = spec.validate(own_device_pubkey, dial_guard)?;
    Ok((spec, peer_label))
}

/// Pre-validates a declarative `bind_unix` target BEFORE writing `dials.json` (`FRIC-020`),
/// failing closed on anything `DialSupervisor` will refuse with `bind_error`:
/// - invalid Unix socket path (length/relative/traversal)
/// - symlinked, missing, foreign-owned, or non-`0700` parent directory
/// - existing symlink at the target path
/// - existing non-socket file/directory at the target path
/// - existing foreign-owned socket at the target path
/// - existing live same-UID socket at the target path (unless `allow_live_same_uid_socket` is
///   set for an in-place idempotent upsert of the exact same persistent dial)
#[cfg(unix)]
pub(crate) fn validate_persist_dial_unix_bind_target(
    path: &Path,
    allow_live_same_uid_socket: bool,
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    use hogman_hostd::sidecar::{
        UnixSocketAccessMode, validate_unix_socket_path, verify_unix_socket_parent_nofollow,
    };

    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("bind_unix path must be valid UTF-8"))?;
    let validated = validate_unix_socket_path(raw)?;
    let parent = validated.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "bind_unix path '{}' has no parent directory",
            sanitize_cli_display(&validated.display().to_string())
        )
    })?;
    verify_unix_socket_parent_nofollow(parent, UnixSocketAccessMode::PrivateOwnerOnly)?;

    let expected_uid = crate::peer_uid::current_uid()
        .map_err(|err| anyhow::anyhow!("failed determining current UID: {err}"))?;

    match std::fs::symlink_metadata(&validated) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(validated),
        Err(err) => bail!(
            "failed inspecting bind_unix path '{}': {err}",
            sanitize_cli_display(&validated.display().to_string())
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to persist bind_unix socket at symlink '{}'",
                    sanitize_cli_display(&validated.display().to_string())
                );
            }
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to persist bind_unix socket over existing non-socket path '{}'",
                    sanitize_cli_display(&validated.display().to_string())
                );
            }
            if meta.uid() != expected_uid {
                bail!(
                    "refusing to persist bind_unix socket '{}' owned by uid {} (expected uid {expected_uid})",
                    sanitize_cli_display(&validated.display().to_string()),
                    meta.uid()
                );
            }
            if !allow_live_same_uid_socket {
                match std::os::unix::net::UnixStream::connect(&validated) {
                    Ok(_) => bail!(
                        "refusing to persist bind_unix socket over existing live Unix socket '{}'",
                        sanitize_cli_display(&validated.display().to_string())
                    ),
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Err(err) => bail!(
                        "refusing to persist bind_unix socket '{}': could not confirm existing socket is stale: {err}",
                        sanitize_cli_display(&validated.display().to_string())
                    ),
                }
            }
            Ok(validated)
        }
    }
}

pub(crate) fn share_uses_lan_identity_headers(spec: &LocalShareSpec) -> bool {
    if spec.kind != LocalShareKind::Web || !spec.identity_headers.enabled {
        return false;
    }
    let Some(ref raw_url) = spec.upstream_url else {
        return false;
    };
    let Ok(parsed) = url::Url::parse(raw_url) else {
        return false;
    };
    parsed
        .host_str()
        .is_some_and(|h| !hogman_hostd::ssrf::is_configured_loopback_host(h))
}

fn web_url_is_loopback(raw_url: &str) -> bool {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(hogman_hostd::ssrf::is_configured_loopback_host))
        .unwrap_or(false)
}

fn game_addr_is_loopback(raw_addr: &str) -> bool {
    if let Ok(sock) = raw_addr.parse::<SocketAddr>() {
        return unmap_ip(sock.ip()).is_loopback();
    }
    raw_addr
        .split_once(':')
        .is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost"))
}

fn describe_share_for_plan(
    pen_slug: &str,
    spec: &LocalShareSpec,
    display_name: Option<&str>,
    default_port: Option<u16>,
    is_new: bool,
) -> (String, Option<&'static str>, Option<String>) {
    let dn_suffix = display_name
        .map(|d| format!(" display_name={:?}", sanitize_cli_display(d)))
        .unwrap_or_default();
    let direct_suffix = if spec.direct_only {
        " [direct-only]"
    } else {
        ""
    };
    match spec.kind {
        LocalShareKind::Web => {
            let target = spec.upstream_url.as_deref().unwrap_or("");
            let is_lo = web_url_is_loopback(target);
            let badge = if is_lo { "[loopback]" } else { "[LAN]" };
            let forwarded_suffix = if spec.forwarded_headers == Some(false) {
                " [no-forwarded-headers]"
            } else {
                ""
            };
            let highlight = if is_new && !is_lo {
                let lan_http_note = if target.starts_with("http://")
                    && spec.forwarded_headers != Some(false)
                {
                    " (sends X-Forwarded-Host in plaintext over LAN http://; set forwarded_headers = false to disable)"
                } else {
                    ""
                };
                Some(format!(
                    "pen '{pen_slug}' share '{}': newly added LAN web target {}{lan_http_note}",
                    spec.slug,
                    sanitize_cli_display(target)
                ))
            } else {
                None
            };
            (
                format!(
                    "web {}{direct_suffix}{forwarded_suffix}{dn_suffix}",
                    sanitize_cli_display(target)
                ),
                Some(badge),
                highlight,
            )
        }
        LocalShareKind::Folder => {
            let root = spec
                .root_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let highlight = if is_new {
                Some(format!(
                    "pen '{pen_slug}' share '{}': newly added folder share {}",
                    spec.slug,
                    sanitize_cli_display(&root)
                ))
            } else {
                None
            };
            (
                format!(
                    "folder {}{direct_suffix}{dn_suffix}",
                    sanitize_cli_display(&root)
                ),
                None,
                highlight,
            )
        }
        LocalShareKind::Game => {
            let proto = spec.game_proto.as_deref().unwrap_or("");
            let addr = spec.backend_addr.as_deref().unwrap_or("");
            let is_lo = game_addr_is_loopback(addr);
            let badge = if is_lo { "[loopback]" } else { "[LAN]" };
            let port_suffix = default_port
                .map(|p| format!(" default_port={p}"))
                .unwrap_or_default();
            let highlight = if is_new && !is_lo {
                Some(format!(
                    "pen '{pen_slug}' share '{}': newly added LAN game target {proto}:{}",
                    spec.slug,
                    sanitize_cli_display(addr)
                ))
            } else {
                None
            };
            (
                format!(
                    "game {proto} {}{port_suffix}{dn_suffix}",
                    sanitize_cli_display(addr)
                ),
                Some(badge),
                highlight,
            )
        }
    }
}

fn check_share_elevations(
    pen_slug: &str,
    prev: Option<&LocalShareSpec>,
    next: &LocalShareSpec,
    next_allow_lan_identity: bool,
    out: &mut Vec<ElevationItem>,
) {
    // 1. Folder `trusted_site = true` bound to `(pen, share_slug, trusted_site, resolved_path)`.
    if next.kind == LocalShareKind::Folder && next.trusted_site {
        let already_same = prev.is_some_and(|p| {
            p.kind == LocalShareKind::Folder && p.trusted_site && p.root_dir == next.root_dir
        });
        if !already_same {
            let path_disp = next
                .root_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let reason = match prev {
                Some(p) if p.trusted_site => "folder root_dir changed on trusted_site share",
                Some(_) => "trusted_site enabled (false -> true)",
                None => "new folder share with trusted_site = true",
            };
            out.push(ElevationItem {
                pen_slug: pen_slug.to_owned(),
                resource: format!("share:{}", next.slug),
                flag: ElevationFlag::TrustedSite,
                reason: reason.to_owned(),
                effective_target: path_disp,
            });
        }
    }

    // 2. Web `allow_lan_identity_headers = true` bound to
    //    `(pen, share_slug, allow_lan_identity_headers, target, upstream_host, upstream_server_name)`.
    if next.kind == LocalShareKind::Web && next.identity_headers.enabled && next_allow_lan_identity
    {
        let already_same = prev.is_some_and(|p| {
            p.kind == LocalShareKind::Web
                && share_uses_lan_identity_headers(p)
                && p.upstream_url == next.upstream_url
                && p.upstream_host == next.upstream_host
                && p.upstream_server_name == next.upstream_server_name
        });
        if !already_same {
            let reason = match prev {
                Some(p) if share_uses_lan_identity_headers(p) => {
                    "target/upstream_host/upstream_server_name changed on LAN identity-headers share"
                }
                Some(_) => "allow_lan_identity_headers enabled",
                None => "new web share with allow_lan_identity_headers = true",
            };
            let mut summary = next.upstream_url.clone().unwrap_or_default();
            if let Some(ref h) = next.upstream_host {
                summary.push_str(&format!(" host={h}"));
            }
            if let Some(ref sni) = next.upstream_server_name {
                summary.push_str(&format!(" sni={sni}"));
            }
            out.push(ElevationItem {
                pen_slug: pen_slug.to_owned(),
                resource: format!("share:{}", next.slug),
                flag: ElevationFlag::AllowLanIdentityHeaders,
                reason: reason.to_owned(),
                effective_target: summary,
            });
        }
    }
}

fn check_listener_elevations(
    pen_slug: &str,
    prev: Option<&LocalStreamSpec>,
    next: &LocalStreamSpec,
    out: &mut Vec<ElevationItem>,
) {
    let next_peers: BTreeSet<String> = next
        .allowed_peers
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let prev_peers: BTreeSet<String> = prev
        .map(|p| {
            p.allowed_peers
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let added_peers = next_peers.iter().any(|p| !prev_peers.contains(p));
    let target_summary = format!(
        "{} peers={} allow_relay={}",
        format_stream_target(next),
        next_peers.len(),
        next.allow_relay
    );

    // 3. Listener `allow_sensitive_port = true` bound to
    //    `(pen, service, allow_sensitive_port, target, resolved_allow_peers_set, allow_relay: false -> true)`.
    if next.allow_sensitive_port {
        let reason = match prev {
            None => Some("new listener with allow_sensitive_port = true"),
            Some(p) if !p.allow_sensitive_port => Some("allow_sensitive_port enabled (false -> true)"),
            Some(p) if p.target_tcp != next.target_tcp => {
                Some("target changed on allow_sensitive_port listener")
            }
            Some(_) if added_peers => {
                Some("new peer(s) added to allow_peers on allow_sensitive_port listener")
            }
            Some(p) if !p.allow_relay && next.allow_relay => {
                Some("allow_relay enabled (false -> true) on allow_sensitive_port listener")
            }
            Some(_) => None,
        };
        if let Some(reason) = reason {
            out.push(ElevationItem {
                pen_slug: pen_slug.to_owned(),
                resource: format!("listener:{}", next.service),
                flag: ElevationFlag::AllowSensitivePort,
                reason: reason.to_owned(),
                effective_target: target_summary.clone(),
            });
        }
    }

    // 4. Listener `allow_loopback_identity_headers = true` bound to
    //    `(pen, service, allow_loopback_identity_headers, target, resolved_allow_peers_set, allow_relay: false -> true)`.
    if next.http_identity && next.allow_loopback_identity_headers {
        let prev_enabled = prev.is_some_and(|p| p.http_identity && p.allow_loopback_identity_headers);
        let reason = match prev {
            None => Some("new listener with allow_loopback_identity_headers = true"),
            Some(_) if !prev_enabled => {
                Some("allow_loopback_identity_headers enabled (false -> true)")
            }
            Some(p) if p.target_tcp != next.target_tcp => {
                Some("target changed on allow_loopback_identity_headers listener")
            }
            Some(_) if added_peers => {
                Some("new peer(s) added to allow_peers on allow_loopback_identity_headers listener")
            }
            Some(p) if !p.allow_relay && next.allow_relay => {
                Some("allow_relay enabled (false -> true) on allow_loopback_identity_headers listener")
            }
            Some(_) => None,
        };
        if let Some(reason) = reason {
            out.push(ElevationItem {
                pen_slug: pen_slug.to_owned(),
                resource: format!("listener:{}", next.service),
                flag: ElevationFlag::AllowLoopbackIdentityHeaders,
                reason: reason.to_owned(),
                effective_target: target_summary,
            });
        }
    }
}

fn format_stream_target(spec: &LocalStreamSpec) -> String {
    match (&spec.target_tcp, &spec.target_unix) {
        (Some(tcp), _) => tcp.to_string(),
        (_, Some(unix)) => sanitize_cli_display(unix),
        (None, None) => "<missing>".to_owned(),
    }
}

fn format_dial_bind(spec: &LocalDialSpec) -> String {
    match (&spec.bind_tcp, &spec.bind_unix) {
        (Some(tcp), _) => tcp.to_string(),
        (_, Some(unix)) => sanitize_cli_display(unix),
        (None, None) => "<missing>".to_owned(),
    }
}

fn format_peer_for_plan(
    peer_hex: &str,
    directory: Option<&hogman_dag::DirectorySnapshot>,
) -> String {
    let short: String = peer_hex.chars().take(12).collect();
    if let Ok(pk) = Ed25519PublicKey::from_hex(peer_hex)
        && let Some(profile) = directory.and_then(|d| d.members.get(&pk))
    {
        return format!(
            "@{}/{} ({short})",
            sanitize_cli_display(&profile.handle),
            sanitize_cli_display(&profile.device_name),
        );
    }
    short
}

fn format_listener_peers_for_plan(
    spec: &LocalStreamSpec,
    override_labels: Option<&[String]>,
    directory: Option<&hogman_dag::DirectorySnapshot>,
) -> String {
    if let Some(labels) = override_labels {
        return labels.join(", ");
    }
    let labels: Vec<String> = spec
        .allowed_peers
        .iter()
        .map(|p| format_peer_for_plan(p, directory))
        .collect();
    labels.join(", ")
}

/// Renders the human-readable Phase 0 apply plan (including `[loopback]`/`[LAN]` badges,
/// informational folder/LAN banner, and widened elevation warnings).
pub fn format_apply_plan(plan: &PlannedManifest) -> String {
    let mut out = String::new();
    let mode = if plan.prune {
        "prune (pen-scoped replace)"
    } else {
        "additive upsert"
    };
    out.push_str(&format!(
        "Manifest: {}\nMode: {mode}\n",
        sanitize_cli_display(&plan.manifest_display_path.display().to_string())
    ));

    for pen in &plan.pens {
        out.push_str(&format!("\nPen: {}\n", sanitize_cli_display(&pen.pen_slug)));
        if pen.diff_items.is_empty() {
            out.push_str("  (no resources)\n");
            continue;
        }
        for item in &pen.diff_items {
            let symbol = match item.op {
                PlanDiffOp::Add => "+",
                PlanDiffOp::Update => "~",
                PlanDiffOp::Remove => "-",
                PlanDiffOp::Unchanged => "=",
            };
            let badge = item
                .target_badge
                .map(|b| format!(" {b}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {symbol} {} {}{badge}: {}\n",
                item.category,
                sanitize_cli_display(&item.name),
                item.detail
            ));
        }
    }

    let highlights = plan.all_info_highlights();
    if !highlights.is_empty() {
        out.push_str("\nNotice (newly added folder shares / LAN targets):\n");
        for h in highlights {
            out.push_str(&format!("  * {h}\n"));
        }
    }

    let elevations = plan.all_elevations();
    if !elevations.is_empty() {
        out.push_str("\nSECURITY ELEVATION REQUIRED:\n");
        for ev in elevations {
            out.push_str(&format!(
                "  ! [{}] {} ({}): {} -> {}\n",
                sanitize_cli_display(&ev.pen_slug),
                sanitize_cli_display(&ev.resource),
                ev.flag.as_str(),
                ev.reason,
                sanitize_cli_display(&ev.effective_target),
            ));
        }
    }

    out
}
