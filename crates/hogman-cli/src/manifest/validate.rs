//! Phase 0 validation, `hostd.json` / standalone `<pid_file>.mode.json` inspection,
//! desired-state synthesis, diff computation, 3-trigger elevation gate (`E1`–`E3`),
//! and human-readable plan rendering for `hogman apply`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::bail;
use hogman_dag::names::{ShareLabel, validate_pen_slug, validate_share_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519PublicKey, GameProtocol, GroupId, HOST_SHARES_MAX_BYTES,
    HOST_SHARES_MAX_ENTRIES, HostShareEntry, HostSharesPayload,
};
use hogman_hostd::config::{
    HostdConfig, HostdRuntimeModeFile, LocalAllowedPeers, LocalShareKind, LocalShareSpec,
    LocalSharesFile, LocalStreamSpec, LocalStreamsFile, MAX_LOCAL_SHARES_FILE_BYTES,
    MAX_LOCAL_STREAMS_FILE_BYTES, MAX_PERSISTENT_STREAMS_PER_PEN, TargetValidationPolicy,
    UpstreamTarget, parse_spki_sha256_pin, validate_folder_target, validate_web_target,
};
use hogman_hostd::ssrf::{DialGuard, unmap_ip};
use hogman_net::stream::validate_stream_service_slug;
use hogman_net::target_validation::is_denied_game_port;

use crate::cli::{resolve_stream_peer_arg, sanitize_cli_display};
use crate::daemon::{
    ConnectBindTarget, LocalConnectSpec, LocalConnectsFile, MAX_LOCAL_CONNECTS_FILE_BYTES,
    MAX_PERSISTENT_CONNECTS_PER_PEN, MAX_PERSISTENT_CONNECTS_TOTAL, default_connects_file_path,
};
#[cfg(unix)]
use crate::ops::{StandaloneHostdStatus, probe_standalone_hostd_live};
use crate::ops::{
    build_merged_host_share_entries, default_cert_status_path, default_hostd_pid_path,
    default_shares_file_path, default_streams_file_path, load_local_shares_file_optional,
};
use crate::state::{PenClientRecord, pen_has_local_owner_custody};

use super::schema::{
    AllowManifestValue, ConnectManifestEntry, HogmanManifest, ListenerManifestEntry, PenManifest,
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
                let mode =
                    HostdRuntimeModeFile::load_from_file(&mode_path).map_err(|err| err.to_string());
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
/// Windows tests exercise the exact same fail-closed logic:
/// - Loopback TCP/UDP listeners, loopback connects, folder shares, and `accept_incoming_sends`
///   are supported on Windows (`I-156`).
/// - Unix-socket targets/binds (`/abs/path.sock`, `unix://`, `.sock` share targets) remain
///   strictly rejected on Windows.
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
        for (service_slug, entry) in &pen.listeners {
            let trimmed = entry.target.trim();
            if trimmed.starts_with('/') || trimmed.starts_with("unix://") {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}': Unix-socket target is not supported on Windows (use loopback TCP/UDP `target` instead)"
                );
            }
        }
        for (connect_name, entry) in &pen.connects {
            let trimmed = entry.bind.trim();
            if trimmed.starts_with('/') || trimmed.starts_with("unix://") {
                bail!(
                    "pen '{pen_slug}' connect '{connect_name}': Unix-socket bind is not supported on Windows (use loopback TCP `bind` instead)"
                );
            }
        }
        for (share_slug, entry) in &pen.shares {
            if let Some(ref target) = entry.target
                && (target.trim().starts_with("unix://") || target.trim().ends_with(".sock"))
            {
                bail!(
                    "pen '{pen_slug}' share '{share_slug}': Unix-socket share targets are not supported on Windows"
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
    pub category: &'static str, // "share", "listener", "connect", "send"
    pub name: String,
    pub detail: String,
    pub target_badge: Option<&'static str>, // Some("[loopback]") or Some("[LAN]")
    pub newly_added_folder_or_lan: Option<String>,
}

/// Trust-boundary flag triggering the 3-trigger `hogman apply` elevation gate (`E1`–`E3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElevationFlag {
    /// E1: Listener targeting a sensitive port (`< 1024` or 29-port D-92 denylist).
    SensitivePortListener,
    /// E2: Listener with `http_identity = true` targeting loopback TCP (UDS exempt).
    LoopbackHttpIdentity,
    /// E3: Pen-level `accept_incoming_sends = true` on a machine holding owner vault custody.
    AcceptIncomingSendsOnOwnerVault,
}

impl ElevationFlag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SensitivePortListener => "sensitive_port",
            Self::LoopbackHttpIdentity => "http_identity",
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
    pub desired_connects_file: LocalConnectsFile,
    pub desired_host_entries: Vec<HostShareEntry>,
    pub desired_accept_incoming_sends: Option<bool>,
    pub accept_incoming_sends_changed: bool,
    pub shares_changed: bool,
    pub streams_changed: bool,
    pub connects_changed: bool,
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
            || self.connects_changed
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

/// Synthesizes and fully validates the Phase 0 desired state, diffs, elevations (`E1`–`E3`),
/// and `hostd.json` / standalone mode gates for one pen.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_and_validate_pen_plan(
    state_dir: &Path,
    rec: &PenClientRecord,
    authority_state: &AuthorityState,
    pen_manifest: &PenManifest,
    prune: bool,
    ipc_active: bool,
    other_pens_connect_binds: &HashSet<ConnectBindTarget>,
    other_pens_connect_count: usize,
) -> anyhow::Result<PenPlan> {
    let pen_slug = rec.pen_slug.clone();
    let group_id = rec.group_id;
    let pen_apex = rec.pen_apex.clone();
    let device_pubkey = rec.device_pubkey;

    let shares_path = default_shares_file_path(state_dir, &group_id);
    let streams_path = default_streams_file_path(state_dir, &group_id);
    let connects_path = default_connects_file_path(state_dir, &group_id);
    let pid_path = default_hostd_pid_path(&shares_path);
    let cert_status_path = default_cert_status_path(&shares_path);

    let existing_shares_file = load_local_shares_file_optional(&shares_path)?
        .unwrap_or_else(|| LocalSharesFile::empty(Some(pen_slug.clone())));
    let existing_streams_file =
        LocalStreamsFile::load_from_file_optional(&streams_path)?.unwrap_or_default();
    let existing_connects_file =
        LocalConnectsFile::load_from_file_optional(&connects_path)?.unwrap_or_default();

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
    let existing_connects_map: BTreeMap<String, LocalConnectSpec> = existing_connects_file
        .connects
        .iter()
        .cloned()
        .map(|c| (c.name.clone(), c))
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
    let mut next_connects_map = if prune {
        BTreeMap::new()
    } else {
        existing_connects_map.clone()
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
    for bind in other_pens_connect_binds {
        match bind {
            ConnectBindTarget::Tcp(addr) => temp_dial_guard.add_forbidden_port(addr.port()),
            ConnectBindTarget::Unix(path) => {
                temp_unix_guards.push(temp_dial_guard.register_forbidden_unix_path(path.clone()));
            }
        }
    }

    // 3. Validate and synthesize manifest connects FIRST (`RT-5`: connects enter temp_dial_guard
    //    before listeners & shares are validated).
    let mut connect_peer_labels: BTreeMap<String, String> = BTreeMap::new();
    for (connect_name, entry) in &pen_manifest.connects {
        let (spec, resolved_peer_label) = synthesize_connect_spec(
            &pen_slug,
            connect_name,
            entry,
            authority_state,
            rec.directory.as_ref(),
            &device_pubkey,
            &temp_dial_guard,
        )?;
        #[cfg(unix)]
        if let Some(ref uds_str) = spec.bind_unix {
            let is_same_connect_same_uds = existing_connects_map
                .get(connect_name)
                .is_some_and(|prev| prev.bind_unix.as_deref() == Some(uds_str.as_str()));
            validate_persist_connect_unix_bind_target(
                Path::new(uds_str),
                is_same_connect_same_uds,
            )?;
        }
        connect_peer_labels.insert(connect_name.clone(), resolved_peer_label);
        next_connects_map.insert(connect_name.clone(), spec);
    }

    let desired_connects_vec: Vec<LocalConnectSpec> = next_connects_map.values().cloned().collect();
    if desired_connects_vec.len() > MAX_PERSISTENT_CONNECTS_PER_PEN {
        bail!(
            "pen '{pen_slug}': persistent connect count {} exceeds maximum ({MAX_PERSISTENT_CONNECTS_PER_PEN}) per pen",
            desired_connects_vec.len()
        );
    }
    if other_pens_connect_count.saturating_add(desired_connects_vec.len())
        > MAX_PERSISTENT_CONNECTS_TOTAL
    {
        bail!(
            "pen '{pen_slug}': total persistent connects ({} in other pens + {}) exceeds host cap ({MAX_PERSISTENT_CONNECTS_TOTAL})",
            other_pens_connect_count,
            desired_connects_vec.len()
        );
    }
    let desired_connects_file = LocalConnectsFile::new(desired_connects_vec);
    let validated_connects =
        desired_connects_file.validate_entries(&device_pubkey, &temp_dial_guard)?;
    for vc in &validated_connects {
        if other_pens_connect_binds.contains(&vc.bind) {
            bail!(
                "pen '{pen_slug}' connect '{}': bind target {} is already claimed by a connect in another pen",
                vc.name,
                vc.bind.display_string()
            );
        }
        match &vc.bind {
            ConnectBindTarget::Tcp(addr) => temp_dial_guard.add_forbidden_port(addr.port()),
            ConnectBindTarget::Unix(path) => {
                let g = temp_dial_guard
                    .try_register_forbidden_unix_path(path.clone())
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "pen '{pen_slug}' connect '{}': Unix socket bind collision: {err}",
                            vc.name
                        )
                    })?;
                temp_unix_guards.push(g);
            }
        }
    }
    let connects_json_len = serde_json::to_vec_pretty(&desired_connects_file)?.len() as u64;
    if connects_json_len > MAX_LOCAL_CONNECTS_FILE_BYTES {
        bail!(
            "pen '{pen_slug}': serialized connects.json size {connects_json_len} exceeds {MAX_LOCAL_CONNECTS_FILE_BYTES} bytes"
        );
    }

    // 4. Validate and synthesize manifest listeners (`streams`, TCP + UDP + TCP+UDP).
    let mut listener_peer_labels: BTreeMap<String, String> = BTreeMap::new();
    for (service_slug, entry) in &pen_manifest.listeners {
        let (spec, peers_desc) = synthesize_listener_spec(
            &pen_slug,
            service_slug,
            entry,
            authority_state,
            rec.directory.as_ref(),
        )?;
        listener_peer_labels.insert(service_slug.clone(), peers_desc);
        next_streams_map.insert(service_slug.clone(), spec);
    }

    let desired_streams_vec: Vec<LocalStreamSpec> = next_streams_map.values().cloned().collect();
    if desired_streams_vec.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
        bail!(
            "pen '{pen_slug}': persistent listener count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
            desired_streams_vec.len()
        );
    }
    let mut desired_streams_file = LocalStreamsFile::new(desired_streams_vec);
    desired_streams_file.pen_slug = Some(pen_slug.clone());
    let _validated_listeners = desired_streams_file.to_listener_specs(
        Some(&pen_slug),
        &pen_apex,
        hogman_hostd::ssrf::UpstreamPolicy::default(),
        &temp_dial_guard,
        false,
    )?;
    let streams_json_len = serde_json::to_vec_pretty(&desired_streams_file)?.len() as u64;
    if streams_json_len > MAX_LOCAL_STREAMS_FILE_BYTES {
        bail!(
            "pen '{pen_slug}': serialized streams.json size {streams_json_len} exceeds {MAX_LOCAL_STREAMS_FILE_BYTES} bytes"
        );
    }

    // 5. Build TargetValidationPolicy and validate/synthesize manifest Web/Folder shares.
    let mut forbidden_folder_roots = vec![state_dir.to_path_buf(), state_dir.join("keys")];
    for file_path in [&shares_path, &cert_status_path, &pid_path] {
        if let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            forbidden_folder_roots.push(parent.to_path_buf());
        }
    }
    let policy =
        TargetValidationPolicy::with_forbidden_self_ports(temp_dial_guard.snapshot_forbidden_ports())
            .with_forbidden_folder_roots(forbidden_folder_roots);

    for (share_slug, entry) in &pen_manifest.shares {
        let spec = synthesize_share_spec(&pen_slug, &pen_apex, share_slug, entry, &policy)?;
        next_shares_map.insert(share_slug.clone(), spec);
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
    let desired_host_entries =
        build_merged_host_share_entries(Some(&desired_shares_file), Some(&desired_streams_file))?;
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

    // 7. Compute per-resource diffs, informational highlights, and 3-trigger elevations (E1-E3).
    let mut diff_items = Vec::new();
    let mut info_highlights = Vec::new();
    let mut elevations = Vec::new();

    // Shares diff + folder/LAN banner.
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
                let (detail, badge, highlight) = describe_share_for_plan(&pen_slug, ns, true);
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
                let mut ps_norm = ps.clone();
                if ps_norm.fqdn.is_none() {
                    ps_norm.fqdn = ns.fqdn.clone();
                }
                let spec_changed = ps_norm != *ns;
                if spec_changed {
                    shares_changed = true;
                }
                let (detail, badge, _) = describe_share_for_plan(&pen_slug, ns, false);
                diff_items.push(PlanDiffItem {
                    op: if spec_changed {
                        PlanDiffOp::Update
                    } else {
                        PlanDiffOp::Unchanged
                    },
                    category: "share",
                    name: slug.clone(),
                    detail,
                    target_badge: badge,
                    newly_added_folder_or_lan: None,
                });
            }
            (None, None) => {}
        }
    }

    // Listeners diff + E1/E2 elevations.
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
                    listener_peer_labels.get(&service).map(String::as_str),
                    rec.directory.as_ref(),
                );
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Add,
                    category: "listener",
                    name: service.clone(),
                    detail: format!(
                        "{} proto={} allow=[{peers_desc}] direct_only={}",
                        format_stream_target(ns),
                        ns.proto.as_str(),
                        ns.direct_only
                    ),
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
                    listener_peer_labels.get(&service).map(String::as_str),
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
                    detail: format!(
                        "{} proto={} allow=[{peers_desc}] direct_only={}",
                        format_stream_target(ns),
                        ns.proto.as_str(),
                        ns.direct_only
                    ),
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

    // Connects diff.
    let all_connect_names: BTreeSet<String> = existing_connects_map
        .keys()
        .chain(next_connects_map.keys())
        .cloned()
        .collect();
    let mut connects_changed = false;
    for connect_name in all_connect_names {
        let prev = existing_connects_map.get(&connect_name);
        let next = next_connects_map.get(&connect_name);
        match (prev, next) {
            (None, Some(nc)) => {
                connects_changed = true;
                let peer_label = connect_peer_labels
                    .get(&connect_name)
                    .cloned()
                    .unwrap_or_else(|| {
                        nc.peer_id
                            .as_deref()
                            .map(|p| format_peer_for_plan(p, rec.directory.as_ref()))
                            .unwrap_or_else(|| "tofu".to_owned())
                    });
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Add,
                    category: "connect",
                    name: connect_name.clone(),
                    detail: format!(
                        "{} -> {} service={}",
                        format_connect_bind(nc),
                        peer_label,
                        nc.service
                    ),
                    target_badge: if nc.bind_tcp.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
                    newly_added_folder_or_lan: None,
                });
            }
            (Some(_), None) => {
                connects_changed = true;
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "connect",
                    name: connect_name.clone(),
                    detail: "removed (--prune)".to_owned(),
                    target_badge: None,
                    newly_added_folder_or_lan: None,
                });
            }
            (Some(pc), Some(nc)) => {
                let changed = pc != nc;
                if changed {
                    connects_changed = true;
                }
                let peer_label = connect_peer_labels
                    .get(&connect_name)
                    .cloned()
                    .unwrap_or_else(|| {
                        nc.peer_id
                            .as_deref()
                            .map(|p| format_peer_for_plan(p, rec.directory.as_ref()))
                            .unwrap_or_else(|| "tofu".to_owned())
                    });
                diff_items.push(PlanDiffItem {
                    op: if changed {
                        PlanDiffOp::Update
                    } else {
                        PlanDiffOp::Unchanged
                    },
                    category: "connect",
                    name: connect_name.clone(),
                    detail: format!(
                        "{} -> {} service={}",
                        format_connect_bind(nc),
                        peer_label,
                        nc.service
                    ),
                    target_badge: if nc.bind_tcp.is_some() {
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

    // E3: Persistent `accept_incoming_sends` diff & owner-vault elevation gate.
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
                && (rec.owner_vault_sealed || pen_has_local_owner_custody(state_dir, &group_id))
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
                        "pen '{pen_slug}': standalone hogman-hostd is running (PID {}) but effective runtime mode file '{}' is missing or unreadable ({reason}); refusing shares/listeners changes (connects-only changes are still allowed)",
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
                    &format!(
                        "standalone hogman-hostd mode file '{}'",
                        live.mode_path.display()
                    ),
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
        desired_connects_file,
        desired_host_entries,
        desired_accept_incoming_sends,
        accept_incoming_sends_changed,
        shares_changed,
        streams_changed,
        connects_changed,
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
            "pen '{pen_slug}': {source_desc} has sealed_sidecar = true; web/folder share '{}' is forbidden in sealed sidecar mode",
            first_share.slug
        );
    }
    for stream in &streams.streams {
        if let Some(tcp) = stream.target_tcp {
            bail!(
                "pen '{pen_slug}': {source_desc} has sealed_sidecar = true; TCP/UDP-target listener '{}' ({tcp}) is forbidden in sealed sidecar mode (only Unix socket targets are permitted)",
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
) -> anyhow::Result<LocalShareSpec> {
    validate_share_slug(share_slug).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid share slug {share_slug:?}: {err}")
    })?;

    let label = ShareLabel::new(share_slug, pen_slug)?;
    let fqdn = label.to_fqdn(pen_apex)?;

    match (&entry.target, &entry.path) {
        (Some(raw_target), None) => {
            let parsed_url = validate_web_target(raw_target, policy)?;
            if parsed_url.scheme() == "https" {
                if let Some(ref pin) = entry.tls_pin {
                    parse_spki_sha256_pin(pin)?;
                }
            } else if entry.tls_pin.is_some() {
                bail!(
                    "pen '{pen_slug}' http:// web share '{share_slug}' must not set HTTPS-only 'tls_pin'"
                );
            }
            Ok(LocalShareSpec {
                slug: share_slug.to_owned(),
                fqdn: Some(fqdn),
                kind: LocalShareKind::Web,
                upstream_url: Some(parsed_url.to_string()),
                tls_pin: entry.tls_pin.clone(),
                root_dir: None,
                direct_only: entry.direct_only.unwrap_or(false),
            })
        }
        (None, Some(raw_path)) => {
            if entry.tls_pin.is_some() {
                bail!(
                    "pen '{pen_slug}' folder share '{share_slug}' must not set web-only 'tls_pin'"
                );
            }
            validate_manifest_absolute_path(
                &format!("pens.{pen_slug}.shares.{share_slug}.path"),
                raw_path,
            )?;
            let validated_dir = validate_folder_target(Path::new(raw_path), policy)?;
            Ok(LocalShareSpec {
                slug: share_slug.to_owned(),
                fqdn: Some(fqdn),
                kind: LocalShareKind::Folder,
                upstream_url: None,
                tls_pin: None,
                root_dir: Some(validated_dir),
                direct_only: entry.direct_only.unwrap_or(false),
            })
        }
        (Some(_), Some(_)) => {
            bail!(
                "pen '{pen_slug}' share '{share_slug}' must set either 'target' (web) OR 'path' (folder), not both"
            );
        }
        (None, None) => {
            bail!(
                "pen '{pen_slug}' share '{share_slug}' must set either 'target' (web URL) or 'path' (folder path)"
            );
        }
    }
}

fn synthesize_listener_spec(
    pen_slug: &str,
    service_slug: &str,
    entry: &ListenerManifestEntry,
    authority_state: &AuthorityState,
    directory: Option<&hogman_dag::DirectorySnapshot>,
) -> anyhow::Result<(LocalStreamSpec, String)> {
    validate_share_slug(service_slug).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid listener slug {service_slug:?}: {err}")
    })?;

    let proto = match entry.proto.as_deref() {
        None => GameProtocol::Tcp,
        Some(raw) => GameProtocol::parse_strict(raw).map_err(|err| {
            anyhow::anyhow!(
                "pen '{pen_slug}' listener '{service_slug}' invalid proto {raw:?}: {err}"
            )
        })?,
    };

    let raw_target = entry.target.trim();
    let (target_tcp, target_unix) = if raw_target.starts_with("unix://") {
        bail!(
            "pen '{pen_slug}' listener '{service_slug}' target must be a raw absolute Unix socket path (e.g. /run/app.sock), not a unix:// URL"
        );
    } else if raw_target.starts_with('/') {
        validate_manifest_absolute_path(
            &format!("pens.{pen_slug}.listeners.{service_slug}.target"),
            raw_target,
        )?;
        (None, Some(raw_target.to_owned()))
    } else {
        let parsed: SocketAddr = raw_target.parse().map_err(|err| {
            anyhow::anyhow!(
                "pen '{pen_slug}' listener '{service_slug}' invalid target {raw_target:?} (expected loopback host:port or /abs/path.sock): {err}"
            )
        })?;
        let canonical_ip = unmap_ip(parsed.ip());
        if !canonical_ip.is_loopback() {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}' target {raw_target:?} must be loopback (127.0.0.1:<port> or [::1]:<port>)"
            );
        }
        (Some(SocketAddr::new(canonical_ip, parsed.port())), None)
    };

    if matches!(proto, GameProtocol::Udp | GameProtocol::TcpUdp) {
        if target_unix.is_some() {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': proto '{}' does not support Unix socket targets",
                proto.as_str()
            );
        }
        if !entry.direct_only {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': proto '{}' is strictly Direct-Only (direct_only = false is forbidden)",
                proto.as_str()
            );
        }
        if entry.http_identity {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': proto '{}' does not support http_identity",
                proto.as_str()
            );
        }
    }

    let (allowed_peers, peers_desc) = match &entry.allow {
        AllowManifestValue::All => {
            if let Some(addr) = target_tcp
                && is_denied_game_port(addr.port())
            {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}': allow = \"all\" is unconditionally forbidden on sensitive port {} — list specific peer devices in allow = [\"@handle/device\", ...]",
                    addr.port()
                );
            }
            if entry.http_identity {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}': allow = \"all\" is unconditionally forbidden with http_identity = true — list specific peer devices in allow = [\"@handle/device\", ...]"
                );
            }
            (LocalAllowedPeers::All, "all".to_owned())
        }
        AllowManifestValue::Explicit(raw_peers) => {
            let mut peer_hex_set = BTreeSet::new();
            let mut peer_labels = Vec::new();
            for raw_peer in raw_peers {
                if raw_peer.trim() == "*" {
                    bail!(
                        "pen '{pen_slug}' listener '{service_slug}': wildcard '*' is forbidden in 'allow'"
                    );
                }
                let resolved =
                    resolve_stream_peer_arg(authority_state, directory, raw_peer, false)?;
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
            (
                LocalAllowedPeers::Explicit(peer_hex_set.into_iter().collect()),
                peer_labels.join(", "),
            )
        }
    };

    let hostd_proto = match proto {
        GameProtocol::Tcp => hogman_hostd::config::GameProtocol::Tcp,
        GameProtocol::Udp => hogman_hostd::config::GameProtocol::Udp,
        GameProtocol::TcpUdp => hogman_hostd::config::GameProtocol::TcpUdp,
    };

    let spec = LocalStreamSpec {
        service: service_slug.to_owned(),
        target_tcp,
        target_unix,
        proto: hostd_proto,
        allowed_peers,
        direct_only: entry.direct_only,
        http_identity: entry.http_identity,
    };
    Ok((spec, peers_desc))
}

fn synthesize_connect_spec(
    pen_slug: &str,
    connect_name: &str,
    entry: &ConnectManifestEntry,
    authority_state: &AuthorityState,
    directory: Option<&hogman_dag::DirectorySnapshot>,
    own_device_pubkey: &Ed25519PublicKey,
    dial_guard: &DialGuard,
) -> anyhow::Result<(LocalConnectSpec, String)> {
    validate_stream_service_slug(connect_name).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid connect name {connect_name:?}: {err}")
    })?;
    validate_stream_service_slug(&entry.service).map_err(|err| {
        anyhow::anyhow!(
            "pen '{pen_slug}' connect '{connect_name}' invalid service slug {:?}: {err}",
            entry.service
        )
    })?;

    let (peer_id, peer_label) = match entry.peer.as_deref() {
        Some(raw_peer) => {
            let resolved = resolve_stream_peer_arg(authority_state, directory, raw_peer, true)?;
            let hex = resolved.peer_id.to_hex();
            let short = &hex[..12];
            let label = match (&resolved.handle, &resolved.device_name) {
                (Some(h), Some(d)) => format!("@{h}/{d} ({short})"),
                _ => short.to_owned(),
            };
            (Some(hex), label)
        }
        None => (None, "tofu".to_owned()),
    };

    let raw_bind = entry.bind.trim();
    let (bind_tcp, bind_unix) = if raw_bind.starts_with("unix://") {
        bail!(
            "pen '{pen_slug}' connect '{connect_name}' bind must be a raw absolute Unix socket path (e.g. /run/app.sock), not a unix:// URL"
        );
    } else if raw_bind.starts_with('/') {
        validate_manifest_absolute_path(
            &format!("pens.{pen_slug}.connects.{connect_name}.bind"),
            raw_bind,
        )?;
        (None, Some(raw_bind.to_owned()))
    } else {
        let parsed: SocketAddr = raw_bind.parse().map_err(|err| {
            anyhow::anyhow!(
                "pen '{pen_slug}' connect '{connect_name}' invalid bind {raw_bind:?} (expected loopback host:port or /abs/path.sock): {err}"
            )
        })?;
        let canonical_ip = unmap_ip(parsed.ip());
        (Some(SocketAddr::new(canonical_ip, parsed.port())), None)
    };

    let spec = LocalConnectSpec {
        name: connect_name.to_owned(),
        service: entry.service.clone(),
        peer_id,
        bind_tcp,
        bind_unix,
    };
    let _ = spec.validate(own_device_pubkey, dial_guard)?;
    Ok((spec, peer_label))
}

/// Pre-validates a declarative Unix-socket `bind` target BEFORE writing `connects.json` (`FRIC-020`),
/// failing closed on anything `ConnectSupervisor` will refuse with `bind_error`.
#[cfg(unix)]
pub(crate) fn validate_persist_connect_unix_bind_target(
    path: &Path,
    allow_live_same_uid_socket: bool,
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    use hogman_hostd::sidecar::{
        UnixSocketAccessMode, validate_unix_socket_path, verify_unix_socket_parent_nofollow,
    };

    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Unix socket bind path must be valid UTF-8"))?;
    let validated = validate_unix_socket_path(raw)?;
    let parent = validated.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "Unix socket bind path '{}' has no parent directory",
            sanitize_cli_display(&validated.display().to_string())
        )
    })?;
    verify_unix_socket_parent_nofollow(parent, UnixSocketAccessMode::PrivateOwnerOnly)?;

    let expected_uid = crate::peer_uid::current_uid()
        .map_err(|err| anyhow::anyhow!("failed determining current UID: {err}"))?;

    match std::fs::symlink_metadata(&validated) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(validated),
        Err(err) => bail!(
            "failed inspecting Unix socket bind path '{}': {err}",
            sanitize_cli_display(&validated.display().to_string())
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to persist Unix socket bind at symlink '{}'",
                    sanitize_cli_display(&validated.display().to_string())
                );
            }
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to persist Unix socket bind over existing non-socket path '{}'",
                    sanitize_cli_display(&validated.display().to_string())
                );
            }
            if meta.uid() != expected_uid {
                bail!(
                    "refusing to persist Unix socket bind '{}' owned by uid {} (expected uid {expected_uid})",
                    sanitize_cli_display(&validated.display().to_string()),
                    meta.uid()
                );
            }
            if !allow_live_same_uid_socket {
                match std::os::unix::net::UnixStream::connect(&validated) {
                    Ok(_) => bail!(
                        "refusing to persist Unix socket bind over existing live Unix socket '{}'",
                        sanitize_cli_display(&validated.display().to_string())
                    ),
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Err(err) => bail!(
                        "refusing to persist Unix socket bind '{}': could not confirm existing socket is stale: {err}",
                        sanitize_cli_display(&validated.display().to_string())
                    ),
                }
            }
            Ok(validated)
        }
    }
}

fn web_url_is_loopback(raw_url: &str) -> bool {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(hogman_hostd::ssrf::is_configured_loopback_host))
        .unwrap_or(false)
}

fn describe_share_for_plan(
    pen_slug: &str,
    spec: &LocalShareSpec,
    is_new: bool,
) -> (String, Option<&'static str>, Option<String>) {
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
            let highlight = if is_new && !is_lo {
                Some(format!(
                    "pen '{pen_slug}' share '{}': newly added LAN web target {} (identity headers disabled automatically for LAN targets)",
                    spec.slug,
                    sanitize_cli_display(target)
                ))
            } else {
                None
            };
            (
                format!("web {}{direct_suffix}", sanitize_cli_display(target)),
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
                format!("folder {}{direct_suffix}", sanitize_cli_display(&root)),
                None,
                highlight,
            )
        }
    }
}

fn check_listener_elevations(
    pen_slug: &str,
    prev: Option<&LocalStreamSpec>,
    next: &LocalStreamSpec,
    out: &mut Vec<ElevationItem>,
) {
    let next_explicit_peers: BTreeSet<String> = match &next.allowed_peers {
        LocalAllowedPeers::All => BTreeSet::new(),
        LocalAllowedPeers::Explicit(v) => v.iter().map(|s| s.to_ascii_lowercase()).collect(),
    };
    let prev_explicit_peers: BTreeSet<String> = prev
        .map(|p| match &p.allowed_peers {
            LocalAllowedPeers::All => BTreeSet::new(),
            LocalAllowedPeers::Explicit(v) => v.iter().map(|s| s.to_ascii_lowercase()).collect(),
        })
        .unwrap_or_default();
    let added_peers = next_explicit_peers
        .iter()
        .any(|p| !prev_explicit_peers.contains(p));
    let peers_summary = match &next.allowed_peers {
        LocalAllowedPeers::All => "all".to_owned(),
        LocalAllowedPeers::Explicit(v) => v.len().to_string(),
    };
    let target_summary = format!(
        "{} proto={} peers={peers_summary} direct_only={}",
        format_stream_target(next),
        next.proto.as_str(),
        next.direct_only
    );

    // E1: Listener targeting a sensitive port (`< 1024` or 29-port D-92 denylist).
    //     Re-triggers on: initial bind, target change, OR any new peer added to `allow`.
    if let Some(next_tcp) = next.target_tcp
        && is_denied_game_port(next_tcp.port())
    {
        let prev_was_sensitive =
            prev.is_some_and(|p| p.target_tcp.is_some_and(|a| is_denied_game_port(a.port())));
        let reason = match prev {
            None => Some(format!(
                "new listener exposing privileged/sensitive port {} to listed peer(s)",
                next_tcp.port()
            )),
            Some(_) if !prev_was_sensitive => Some(format!(
                "listener retargeted to sensitive port {}",
                next_tcp.port()
            )),
            Some(p) if p.target_tcp != next.target_tcp => Some(format!(
                "target changed on sensitive-port listener (port {})",
                next_tcp.port()
            )),
            Some(_) if added_peers => Some(format!(
                "new peer(s) added to 'allow' on sensitive-port listener (port {})",
                next_tcp.port()
            )),
            Some(_) => None,
        };
        if let Some(reason) = reason {
            out.push(ElevationItem {
                pen_slug: pen_slug.to_owned(),
                resource: format!("listener:{}", next.service),
                flag: ElevationFlag::SensitivePortListener,
                reason,
                effective_target: target_summary.clone(),
            });
        }
    }

    // E2: Listener with `http_identity = true` targeting loopback TCP (`target_tcp.is_some()`).
    //     NOT triggered for `0600` owner-only Unix sockets.
    //     Re-triggers on: newly enabled OR loopback target changed.
    if next.http_identity && next.target_tcp.is_some() {
        let prev_loopback_http = prev.is_some_and(|p| p.http_identity && p.target_tcp.is_some());
        let reason = match prev {
            None => Some(
                "new loopback TCP listener with http_identity = true (other local processes can connect to loopback and spoof X-Hogman-* headers; prefer a 0600 Unix socket)",
            ),
            Some(_) if !prev_loopback_http => Some(
                "http_identity = true enabled on loopback TCP listener (other local processes can spoof X-Hogman-* headers; prefer a 0600 Unix socket)",
            ),
            Some(p) if p.target_tcp != next.target_tcp => Some(
                "loopback TCP target changed on http_identity = true listener",
            ),
            Some(_) => None,
        };
        if let Some(reason) = reason {
            out.push(ElevationItem {
                pen_slug: pen_slug.to_owned(),
                resource: format!("listener:{}", next.service),
                flag: ElevationFlag::LoopbackHttpIdentity,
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

fn format_connect_bind(spec: &LocalConnectSpec) -> String {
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
    override_desc: Option<&str>,
    directory: Option<&hogman_dag::DirectorySnapshot>,
) -> String {
    if let Some(desc) = override_desc {
        return desc.to_owned();
    }
    match &spec.allowed_peers {
        LocalAllowedPeers::All => "all".to_owned(),
        LocalAllowedPeers::Explicit(peers) => {
            let labels: Vec<String> = peers
                .iter()
                .map(|p| format_peer_for_plan(p, directory))
                .collect();
            labels.join(", ")
        }
    }
}

/// Renders the human-readable Phase 0 apply plan (including `[loopback]`/`[LAN]` badges,
/// informational folder/LAN banner, and `E1`–`E3` elevation warnings).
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
