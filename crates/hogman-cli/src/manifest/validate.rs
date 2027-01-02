//! Phase 0 validation, desired-state synthesis, diff computation, 3-trigger elevation gate
//! (`E1`–`E3`), and human-readable plan rendering for `hogman apply`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::bail;
use hogman_dag::names::{ShareLabel, validate_pen_slug, validate_share_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519PublicKey, GroupId, HOST_SHARES_MAX_BYTES,
    HOST_SHARES_MAX_ENTRIES, HostShareEntry, HostSharesPayload, StreamProto,
};
use hogman_hostd::HostdError;
use hogman_hostd::config::{
    LocalAllowedPeers, LocalShareKind, LocalShareSpec, LocalSharesFile, LocalStreamSpec,
    LocalStreamsFile, MAX_LOCAL_SHARES_FILE_BYTES, MAX_LOCAL_STREAMS_FILE_BYTES,
    MAX_PERSISTENT_STREAMS_PER_PEN, TargetValidationPolicy, parse_spki_sha256_pin,
    validate_folder_target, validate_legacy_v1_backup_slot, validate_web_target,
};
use hogman_hostd::ssrf::{DialGuard, unmap_ip};
use hogman_net::stream::validate_stream_service_slug;
use hogman_net::target_validation::is_denied_game_port;

use crate::cli::{resolve_stream_peer_arg, sanitize_cli_display};
use crate::daemon::{
    ConnectBindTarget, LocalConnectSpec, LocalConnectsFile, MAX_LOCAL_CONNECTS_FILE_BYTES,
    MAX_PERSISTENT_CONNECTS_PER_PEN, MAX_PERSISTENT_CONNECTS_TOTAL, default_connects_file_path,
};
use crate::ops::{
    ResolvedConnectService, build_merged_host_share_entries, default_cert_status_path,
    default_shares_file_path, default_streams_file_path, resolve_effective_connect_services,
};
use crate::service::{
    MAX_ADDON_EXEC_ARGS, MAX_ADDON_SERVICES, MAX_SERVICES_LEDGER_BYTES, ManagedAddonServiceSpec,
    ManagedServicesLedger, SERVICES_LEDGER_VERSION, ServiceEnv, load_services_ledger_optional,
    refuse_root_for_addon_service, validate_addon_service_for_platform,
    validate_addon_service_slug, verify_addon_service_spec,
};
use crate::state::PenClientRecord;

use super::schema::{
    AllowManifestValue, ConnectManifestEntry, HogmanManifest, ListenerManifestEntry, PenManifest,
    ServiceManifestEntry, ShareManifestEntry, expand_listener_placeholders,
    expand_service_placeholders, validate_manifest_absolute_path,
};

/// Validates platform-specific Phase 0 restrictions (`#[cfg(not(unix))]` / Windows).
///
/// Exposed with an explicit `is_windows` parameter so both Unix unit tests and native
/// Windows tests exercise the exact same fail-closed logic:
/// - Loopback TCP/UDP listeners, loopback connects, and folder shares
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
            if entry.peer_identity_key.is_some() {
                bail!(
                    "pen '{pen_slug}' listener '{service_slug}': Unix-socket peer_identity_key is not supported on Windows"
                );
            }
            let trimmed = entry.target.trim();
            if trimmed.starts_with('/')
                || trimmed.starts_with("unix://")
                || trimmed.starts_with("{home}")
            {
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

/// Trust-boundary flag triggering the 2-trigger `hogman apply` elevation gate (`E1`–`E2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElevationFlag {
    /// E1: Listener targeting a sensitive port (`< 1024` or 29-port D-92 denylist).
    SensitivePortListener,
    /// E2: Listener with `http_identity = true` targeting loopback TCP (UDS exempt).
    LoopbackHttpIdentity,
}

impl ElevationFlag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SensitivePortListener => "sensitive_port",
            Self::LoopbackHttpIdentity => "http_identity",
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
    pub shares_changed: bool,
    pub streams_changed: bool,
    pub connects_changed: bool,
    pub published_metadata_changed: bool,
    pub requires_host_active: bool,
    pub diff_items: Vec<PlanDiffItem>,
    pub elevations: Vec<ElevationItem>,
    pub info_highlights: Vec<String>,
    pub migration_notes: Vec<String>,
}

impl PenPlan {
    pub fn has_any_change(&self) -> bool {
        self.shares_changed
            || self.streams_changed
            || self.connects_changed
            || self.published_metadata_changed
    }
}

/// Single service resource entry rendered in the Phase 0 apply plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDiffItem {
    pub op: PlanDiffOp,
    pub name: String,
    pub exec: Vec<String>,
    pub cwd: Option<String>,
    pub detail: String,
}

/// Complete validated Phase 0 plan for host-wide `[services.*]` ready for reconciliation.
#[derive(Debug, Clone)]
pub struct ServicesPlan {
    pub desired_ledger: ManagedServicesLedger,
    pub existing_ledger: ManagedServicesLedger,
    pub diff_items: Vec<ServiceDiffItem>,
    pub to_install: BTreeMap<String, ManagedAddonServiceSpec>,
    pub to_remove: Vec<String>,
    pub changed: bool,
}

/// Complete validated Phase 0 plan across optional host-wide `[services.*]` and all targeted pens
/// in deterministic sorted order.
#[derive(Debug, Clone)]
pub struct PlannedManifest {
    pub manifest_display_path: PathBuf,
    pub services: Option<ServicesPlan>,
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

    pub fn all_migration_notes(&self) -> Vec<&str> {
        self.pens
            .iter()
            .flat_map(|p| p.migration_notes.iter().map(String::as_str))
            .collect()
    }

    pub fn has_any_change(&self) -> bool {
        self.services.as_ref().is_some_and(|s| s.changed)
            || self.pens.iter().any(PenPlan::has_any_change)
    }

    pub fn removal_count(&self) -> usize {
        let svc_removals = self.services.as_ref().map_or(0, |s| s.to_remove.len());
        let pen_removals: usize = self
            .pens
            .iter()
            .map(|p| {
                p.diff_items
                    .iter()
                    .filter(|d| d.op == PlanDiffOp::Remove)
                    .count()
            })
            .sum();
        svc_removals.saturating_add(pen_removals)
    }

    pub fn has_any_removal(&self) -> bool {
        self.removal_count() > 0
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
        if manifest.services.is_some() {
            return Ok(Vec::new());
        }
        bail!(
            "hogman.toml declares no pens under [pens.<pen_slug>] and no services under [services.<name>]"
        );
    }

    let mut selected = Vec::with_capacity(manifest.pens.len());
    for slug in manifest.pens.keys() {
        validate_pen_slug(slug)
            .map_err(|err| anyhow::anyhow!("invalid pen slug {:?} in hogman.toml: {err}", slug))?;
        selected.push(slug.clone());
    }
    Ok(selected)
}

fn format_service_spec_for_plan(exec: &[String], cwd: Option<&str>) -> String {
    let args: Vec<String> = exec.iter().map(|a| sanitize_cli_display(a)).collect();
    match cwd {
        Some(dir) => format!("exec=[{}] cwd={}", args.join(", "), sanitize_cli_display(dir)),
        None => format!("exec=[{}]", args.join(", ")),
    }
}

/// Validates and plans host-wide `[services.<name>]` reconciliation against `<state_dir>/services.json`.
pub(crate) fn build_and_validate_services_plan(
    state_dir: &Path,
    services_map: &BTreeMap<String, ServiceManifestEntry>,
    service_env: &ServiceEnv,
) -> anyhow::Result<ServicesPlan> {
    refuse_root_for_addon_service(service_env)?;
    if services_map.len() > MAX_ADDON_SERVICES {
        bail!(
            "hogman.toml declares {} services under [services.*] (maximum allowed is {MAX_ADDON_SERVICES})",
            services_map.len()
        );
    }

    let existing_ledger = load_services_ledger_optional(state_dir)?;
    let home_dir = service_env.home_dir.as_deref();
    let mut desired_services: BTreeMap<String, ManagedAddonServiceSpec> = BTreeMap::new();

    for (slug, entry) in services_map {
        validate_addon_service_slug(slug)?;
        if entry.exec.is_empty() || entry.exec.len() > MAX_ADDON_EXEC_ARGS {
            bail!(
                "services.{slug}.exec must contain 1..={MAX_ADDON_EXEC_ARGS} arguments (got {})",
                entry.exec.len()
            );
        }

        let mut expanded_exec = Vec::with_capacity(entry.exec.len());
        for (idx, raw_arg) in entry.exec.iter().enumerate() {
            let expanded = expand_service_placeholders(
                &format!("services.{slug}.exec[{idx}]"),
                raw_arg,
                home_dir,
                state_dir,
            )?;
            expanded_exec.push(expanded);
        }
        validate_manifest_absolute_path(
            &format!("services.{slug}.exec[0]"),
            &expanded_exec[0],
        )?;

        let expanded_cwd = match entry.cwd.as_deref() {
            Some(raw_cwd) => {
                let expanded = expand_service_placeholders(
                    &format!("services.{slug}.cwd"),
                    raw_cwd,
                    home_dir,
                    state_dir,
                )?;
                validate_manifest_absolute_path(&format!("services.{slug}.cwd"), &expanded)?;
                Some(expanded)
            }
            None => None,
        };

        let raw_spec = ManagedAddonServiceSpec {
            exec: expanded_exec,
            cwd: expanded_cwd,
        };
        let verified = verify_addon_service_spec(slug, &raw_spec)?;
        validate_addon_service_for_platform(service_env, &verified)?;

        desired_services.insert(
            slug.clone(),
            ManagedAddonServiceSpec {
                exec: verified.exec,
                cwd: verified.cwd,
            },
        );
    }

    let desired_ledger = ManagedServicesLedger {
        version: SERVICES_LEDGER_VERSION,
        services: desired_services,
    };
    let serialized_len = serde_json::to_vec_pretty(&desired_ledger)?.len();
    if serialized_len > MAX_SERVICES_LEDGER_BYTES {
        bail!(
            "serialized services.json size {serialized_len} exceeds maximum allowed ({MAX_SERVICES_LEDGER_BYTES} bytes)"
        );
    }

    let all_slugs: BTreeSet<String> = existing_ledger
        .services
        .keys()
        .chain(desired_ledger.services.keys())
        .cloned()
        .collect();

    let mut diff_items = Vec::new();
    let mut to_install = BTreeMap::new();
    let mut to_remove = Vec::new();
    let mut changed = false;

    for slug in all_slugs {
        let prev = existing_ledger.services.get(&slug);
        let next = desired_ledger.services.get(&slug);
        match (prev, next) {
            (None, Some(ns)) => {
                changed = true;
                to_install.insert(slug.clone(), ns.clone());
                diff_items.push(ServiceDiffItem {
                    op: PlanDiffOp::Add,
                    name: slug,
                    exec: ns.exec.clone(),
                    cwd: ns.cwd.clone(),
                    detail: format_service_spec_for_plan(&ns.exec, ns.cwd.as_deref()),
                });
            }
            (Some(ps), Some(ns)) => {
                if ps != ns {
                    changed = true;
                    to_install.insert(slug.clone(), ns.clone());
                    diff_items.push(ServiceDiffItem {
                        op: PlanDiffOp::Update,
                        name: slug,
                        exec: ns.exec.clone(),
                        cwd: ns.cwd.clone(),
                        detail: format_service_spec_for_plan(&ns.exec, ns.cwd.as_deref()),
                    });
                } else {
                    diff_items.push(ServiceDiffItem {
                        op: PlanDiffOp::Unchanged,
                        name: slug,
                        exec: ns.exec.clone(),
                        cwd: ns.cwd.clone(),
                        detail: format_service_spec_for_plan(&ns.exec, ns.cwd.as_deref()),
                    });
                }
            }
            (Some(ps), None) => {
                changed = true;
                to_remove.push(slug.clone());
                diff_items.push(ServiceDiffItem {
                    op: PlanDiffOp::Remove,
                    name: slug,
                    exec: ps.exec.clone(),
                    cwd: ps.cwd.clone(),
                    detail: format!(
                        "removed (was {})",
                        format_service_spec_for_plan(&ps.exec, ps.cwd.as_deref())
                    ),
                });
            }
            (None, None) => {}
        }
    }

    Ok(ServicesPlan {
        desired_ledger,
        existing_ledger,
        diff_items,
        to_install,
        to_remove,
        changed,
    })
}

/// Synthesizes and fully validates the Phase 0 desired state, diffs, and elevations (`E1`–`E2`)
/// for one declared pen (always reconciling to the exact declared set for that pen).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_and_validate_pen_plan(
    state_dir: &Path,
    home_dir: Option<&Path>,
    rec: &PenClientRecord,
    authority_state: &AuthorityState,
    pen_manifest: &PenManifest,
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
    let cert_status_path = default_cert_status_path(&shares_path);

    let mut migration_notes = Vec::new();
    let (existing_shares_file, force_shares_write) =
        match LocalSharesFile::load_from_file_optional_with_source_version(&shares_path) {
            Ok(Some((file, 1))) => {
                let _ = validate_legacy_v1_backup_slot(&shares_path)?;
                migration_notes.push(format!(
                    "pen '{pen_slug}': upgrading legacy v1 shares.json to v2 format (preserving shares.json.v1.bak)"
                ));
                (file, true)
            }
            Ok(Some((file, _))) => (file, false),
            Ok(None) => (LocalSharesFile::empty(Some(pen_slug.clone())), false),
            Err(HostdError::LegacySchemaVersion(reason)) => {
                let _ = validate_legacy_v1_backup_slot(&shares_path)?;
                migration_notes.push(format!(
                    "pen '{pen_slug}': replacing unmigrated legacy v1 shares.json with v2 format (preserving shares.json.v1.bak; reason: {})",
                    sanitize_cli_display(&reason)
                ));
                (LocalSharesFile::empty(Some(pen_slug.clone())), true)
            }
            Err(err) => return Err(err.into()),
        };
    let (existing_streams_file, force_streams_write) =
        match LocalStreamsFile::load_from_file_optional_with_source_version(&streams_path) {
            Ok(Some((file, 1))) => {
                let _ = validate_legacy_v1_backup_slot(&streams_path)?;
                migration_notes.push(format!(
                    "pen '{pen_slug}': upgrading legacy v1 streams.json to v2 format (preserving streams.json.v1.bak)"
                ));
                (file, true)
            }
            Ok(Some((file, _))) => (file, false),
            Ok(None) => (LocalStreamsFile::default(), false),
            Err(HostdError::LegacySchemaVersion(reason)) => {
                let _ = validate_legacy_v1_backup_slot(&streams_path)?;
                migration_notes.push(format!(
                    "pen '{pen_slug}': replacing unmigrated legacy v1 streams.json with v2 format (preserving streams.json.v1.bak; reason: {})",
                    sanitize_cli_display(&reason)
                ));
                (LocalStreamsFile::default(), true)
            }
            Err(err) => return Err(err.into()),
        };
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

    // 1. Build empty base maps: declared pens always reconcile to the exact set in hogman.toml
    //    (unlisted live entries in a declared pen are pruned; undeclared pens are never touched).
    let mut next_shares_map: BTreeMap<String, LocalShareSpec> = BTreeMap::new();
    let mut next_streams_map: BTreeMap<String, LocalStreamSpec> = BTreeMap::new();
    let mut next_connects_map: BTreeMap<String, LocalConnectSpec> = BTreeMap::new();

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
    let resolved_connect_services = resolve_effective_connect_services(authority_state, rec);
    let mut connect_peer_labels: BTreeMap<String, String> = BTreeMap::new();
    for (connect_name, entry) in &pen_manifest.connects {
        let (spec, resolved_peer_label) = synthesize_connect_spec(
            &pen_slug,
            connect_name,
            entry,
            rec,
            authority_state,
            &resolved_connect_services,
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
            home_dir,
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
    let desired_streams_file = LocalStreamsFile::new(desired_streams_vec);
    let _validated_listeners = desired_streams_file.to_stream_service_specs(&temp_dial_guard)?;
    let streams_json_len = serde_json::to_vec_pretty(&desired_streams_file)?.len() as u64;
    if streams_json_len > MAX_LOCAL_STREAMS_FILE_BYTES {
        bail!(
            "pen '{pen_slug}': serialized streams.json size {streams_json_len} exceeds {MAX_LOCAL_STREAMS_FILE_BYTES} bytes"
        );
    }

    // 5. Build TargetValidationPolicy and validate/synthesize manifest Web/Folder shares.
    let mut forbidden_folder_roots = vec![state_dir.to_path_buf(), state_dir.join("keys")];
    for file_path in [&shares_path, &cert_status_path] {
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
    let mut shares_changed = force_shares_write;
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
            (Some(ps), None) => {
                shares_changed = true;
                let (was_detail, badge, _) = describe_share_for_plan(&pen_slug, ps, false);
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "share",
                    name: slug.clone(),
                    detail: format!("removed (was {was_detail})"),
                    target_badge: badge,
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
    let mut streams_changed = force_streams_write;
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
                    detail: format_listener_detail_for_plan(ns, &peers_desc),
                    target_badge: if ns.target_addr.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
                    newly_added_folder_or_lan: None,
                });
                check_listener_elevations(&pen_slug, None, ns, &mut elevations);
            }
            (Some(ps), None) => {
                streams_changed = true;
                let peers_desc =
                    format_listener_peers_for_plan(ps, None, rec.directory.as_ref());
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "listener",
                    name: service.clone(),
                    detail: format!(
                        "removed (was {})",
                        format_listener_detail_for_plan(ps, &peers_desc)
                    ),
                    target_badge: if ps.target_addr.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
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
                    detail: format_listener_detail_for_plan(ns, &peers_desc),
                    target_badge: if ns.target_addr.is_some() {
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
                let exit_suffix = if nc.browser_exit {
                    " [browser_exit]"
                } else {
                    ""
                };
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Add,
                    category: "connect",
                    name: connect_name.clone(),
                    detail: format!(
                        "{} -> {} service={}{exit_suffix}",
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
            (Some(pc), None) => {
                connects_changed = true;
                let peer_label = pc
                    .peer_id
                    .as_deref()
                    .map(|p| format_peer_for_plan(p, rec.directory.as_ref()))
                    .unwrap_or_else(|| "tofu".to_owned());
                let exit_suffix = if pc.browser_exit {
                    " [browser_exit]"
                } else {
                    ""
                };
                diff_items.push(PlanDiffItem {
                    op: PlanDiffOp::Remove,
                    category: "connect",
                    name: connect_name.clone(),
                    detail: format!(
                        "removed (was {} -> {} service={}{exit_suffix})",
                        format_connect_bind(pc),
                        peer_label,
                        pc.service
                    ),
                    target_badge: if pc.bind_tcp.is_some() {
                        Some("[loopback]")
                    } else {
                        None
                    },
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
                let exit_suffix = if nc.browser_exit {
                    " [browser_exit]"
                } else {
                    ""
                };
                diff_items.push(PlanDiffItem {
                    op: if changed {
                        PlanDiffOp::Update
                    } else {
                        PlanDiffOp::Unchanged
                    },
                    category: "connect",
                    name: connect_name.clone(),
                    detail: format!(
                        "{} -> {} service={}{exit_suffix}",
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
        shares_changed,
        streams_changed,
        connects_changed,
        published_metadata_changed,
        requires_host_active,
        diff_items,
        elevations,
        info_highlights,
        migration_notes,
    })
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
    home_dir: Option<&Path>,
    authority_state: &AuthorityState,
    directory: Option<&hogman_dag::DirectorySnapshot>,
) -> anyhow::Result<(LocalStreamSpec, String)> {
    validate_share_slug(service_slug).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid listener slug {service_slug:?}: {err}")
    })?;

    let proto = match entry.proto.as_deref() {
        None => StreamProto::Tcp,
        Some(raw) => StreamProto::parse_strict(raw).map_err(|err| {
            anyhow::anyhow!(
                "pen '{pen_slug}' listener '{service_slug}' invalid proto {raw:?}: {err}"
            )
        })?,
    };

    let target_field_label = format!("pens.{pen_slug}.listeners.{service_slug}.target");
    let expanded_target =
        expand_listener_placeholders(&target_field_label, &entry.target, home_dir)?;
    let raw_target = expanded_target.trim();
    let (target_addr, target_unix) = if raw_target.starts_with("unix://") {
        bail!(
            "pen '{pen_slug}' listener '{service_slug}' target must be a raw absolute Unix socket path (e.g. /run/app.sock), not a unix:// URL"
        );
    } else if raw_target.starts_with('/') {
        validate_manifest_absolute_path(&target_field_label, raw_target)?;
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

    let peer_identity_key = match entry.peer_identity_key.as_deref() {
        Some(raw_key) => {
            let key_field_label =
                format!("pens.{pen_slug}.listeners.{service_slug}.peer_identity_key");
            let expanded_key =
                expand_listener_placeholders(&key_field_label, raw_key, home_dir)?;
            validate_manifest_absolute_path(&key_field_label, &expanded_key)?;
            Some(expanded_key)
        }
        None => None,
    };

    if matches!(proto, StreamProto::Udp | StreamProto::TcpUdp) {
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

    if peer_identity_key.is_some() {
        if target_unix.is_none() {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': peer_identity_key requires a Unix socket target (forbidden on TCP/UDP loopback targets)"
            );
        }
        if proto != StreamProto::Tcp {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': peer_identity_key is supported only with proto = \"tcp\""
            );
        }
        if entry.http_identity {
            bail!(
                "pen '{pen_slug}' listener '{service_slug}': peer_identity_key cannot be combined with http_identity = true"
            );
        }
    }

    let (allowed_peers, peers_desc) = match &entry.allow {
        AllowManifestValue::All => {
            if let Some(addr) = target_addr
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

    let spec = LocalStreamSpec {
        service: service_slug.to_owned(),
        target_addr,
        target_unix,
        proto,
        allowed_peers,
        direct_only: entry.direct_only,
        http_identity: entry.http_identity,
        peer_identity_key,
    };
    Ok((spec, peers_desc))
}

#[allow(clippy::too_many_arguments)]
fn synthesize_connect_spec(
    pen_slug: &str,
    connect_name: &str,
    entry: &ConnectManifestEntry,
    rec: &PenClientRecord,
    authority_state: &AuthorityState,
    resolved_connect_services: &[ResolvedConnectService],
    own_device_pubkey: &Ed25519PublicKey,
    dial_guard: &DialGuard,
) -> anyhow::Result<(LocalConnectSpec, String)> {
    let directory = rec.directory.as_ref();
    validate_stream_service_slug(connect_name).map_err(|err| {
        anyhow::anyhow!("pen '{pen_slug}' invalid connect name {connect_name:?}: {err}")
    })?;
    validate_stream_service_slug(&entry.service).map_err(|err| {
        anyhow::anyhow!(
            "pen '{pen_slug}' connect '{connect_name}' invalid service slug {:?}: {err}",
            entry.service
        )
    })?;

    let (peer_id, explicit_peer_pk, peer_label) = match entry.peer.as_deref() {
        Some(raw_peer) => {
            let resolved = resolve_stream_peer_arg(authority_state, directory, raw_peer, true)?;
            let hex = resolved.peer_id.to_hex();
            let short = &hex[..12];
            let label = match (&resolved.handle, &resolved.device_name) {
                (Some(h), Some(d)) => format!("@{h}/{d} ({short})"),
                _ => short.to_owned(),
            };
            (Some(hex), Some(resolved.peer_id), label)
        }
        None => (None, None, "tofu".to_owned()),
    };

    let raw_bind = entry.bind.trim();
    let (bind_tcp, bind_unix) = if raw_bind.starts_with("unix://") {
        bail!(
            "pen '{pen_slug}' connect '{connect_name}' bind must be a raw absolute Unix socket path (e.g. /run/app.sock), not a unix:// URL"
        );
    } else if raw_bind.starts_with('/') {
        if entry.browser_exit {
            bail!(
                "pen '{pen_slug}' connect '{connect_name}': browser_exit = true requires an IPv4 loopback TCP bind 127.0.0.1:<1024..=65535> (Unix socket binds are not supported)"
            );
        }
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
        if entry.browser_exit {
            match parsed {
                SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::LOCALHOST && v4.port() >= 1024 => {
                    (Some(SocketAddr::V4(v4)), None)
                }
                _ => bail!(
                    "pen '{pen_slug}' connect '{connect_name}': browser_exit = true requires an IPv4 loopback bind 127.0.0.1:<1024..=65535> (IPv6 [::1], non-loopback, and ports < 1024 are rejected)"
                ),
            }
        } else {
            let canonical_ip = unmap_ip(parsed.ip());
            (Some(SocketAddr::new(canonical_ip, parsed.port())), None)
        }
    };

    if entry.browser_exit {
        let validate_target_svc = |svc: &ResolvedConnectService| -> anyhow::Result<()> {
            if svc.proto.allows_udp() {
                bail!(
                    "pen '{pen_slug}' connect '{connect_name}': browser_exit = true requires a TCP-only listener (service '{}' uses {})",
                    entry.service,
                    svc.proto.as_str()
                );
            }
            if svc.http_identity {
                bail!(
                    "pen '{pen_slug}' connect '{connect_name}': browser_exit = true requires a raw TCP SOCKS5 listener (service '{}' has http_identity = true)",
                    entry.service
                );
            }
            Ok(())
        };

        if let Some(target_pk) = explicit_peer_pk {
            if let Some(svc) = resolved_connect_services
                .iter()
                .find(|s| s.host_peer_id == target_pk && s.slug == entry.service)
            {
                validate_target_svc(svc)?;
            }
        } else if let Some(&pinned_pk) = rec.pinned_stream_hosts.get(&entry.service) {
            if let Some(svc) = resolved_connect_services
                .iter()
                .find(|s| s.host_peer_id == pinned_pk && s.slug == entry.service)
            {
                validate_target_svc(svc)?;
            }
        } else {
            let candidates: Vec<&ResolvedConnectService> = resolved_connect_services
                .iter()
                .filter(|s| s.slug == entry.service && s.host_peer_id != *own_device_pubkey)
                .collect();
            if let [svc] = candidates.as_slice() {
                validate_target_svc(svc)?;
            } else if candidates.len() > 1
                && candidates
                    .iter()
                    .all(|s| s.proto.allows_udp() || s.http_identity)
            {
                bail!(
                    "pen '{pen_slug}' connect '{connect_name}': browser_exit = true requires a raw TCP listener, but all advertised '{}' services use UDP or http_identity",
                    entry.service
                );
            }
        }
    }

    let spec = LocalConnectSpec {
        name: connect_name.to_owned(),
        service: entry.service.clone(),
        peer_id,
        bind_tcp,
        bind_unix,
        browser_exit: entry.browser_exit,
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

    use hogman_hostd::unix_sock::{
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
    if let Some(next_addr) = next.target_addr
        && is_denied_game_port(next_addr.port())
    {
        let prev_was_sensitive =
            prev.is_some_and(|p| p.target_addr.is_some_and(|a| is_denied_game_port(a.port())));
        let reason = match prev {
            None => Some(format!(
                "new listener exposing privileged/sensitive port {} to listed peer(s)",
                next_addr.port()
            )),
            Some(_) if !prev_was_sensitive => Some(format!(
                "listener retargeted to sensitive port {}",
                next_addr.port()
            )),
            Some(p) if p.target_addr != next.target_addr => Some(format!(
                "target changed on sensitive-port listener (port {})",
                next_addr.port()
            )),
            Some(_) if added_peers => Some(format!(
                "new peer(s) added to 'allow' on sensitive-port listener (port {})",
                next_addr.port()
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

    // E2: Listener with `http_identity = true` targeting loopback TCP (`target_addr.is_some()`).
    //     NOT triggered for `0600` owner-only Unix sockets.
    //     Re-triggers on: newly enabled OR loopback target changed.
    if next.http_identity && next.target_addr.is_some() {
        let prev_loopback_http = prev.is_some_and(|p| p.http_identity && p.target_addr.is_some());
        let reason = match prev {
            None => Some(
                "new loopback TCP listener with http_identity = true (other local processes can connect to loopback and spoof X-Hogman-* headers; prefer a 0600 Unix socket)",
            ),
            Some(_) if !prev_loopback_http => Some(
                "http_identity = true enabled on loopback TCP listener (other local processes can spoof X-Hogman-* headers; prefer a 0600 Unix socket)",
            ),
            Some(p) if p.target_addr != next.target_addr => Some(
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
    match (&spec.target_addr, &spec.target_unix) {
        (Some(addr), _) => addr.to_string(),
        (_, Some(unix)) => sanitize_cli_display(unix),
        (None, None) => "<missing>".to_owned(),
    }
}

fn format_listener_detail_for_plan(spec: &LocalStreamSpec, peers_desc: &str) -> String {
    let mut detail = format!(
        "{} proto={} allow=[{peers_desc}] direct_only={}",
        format_stream_target(spec),
        spec.proto.as_str(),
        spec.direct_only
    );
    if let Some(ref key_path) = spec.peer_identity_key {
        detail.push_str(&format!(
            " peer_identity_key={}",
            sanitize_cli_display(key_path)
        ));
    }
    detail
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

/// Renders the changed `[services.*]` section (full resolved `exec` argv and `cwd` for every
/// added, updated, or removed service) for both the apply plan and `--yes` stderr audit logging.
pub(crate) fn format_services_plan_section(svc_plan: &ServicesPlan) -> String {
    let changed_items: Vec<&ServiceDiffItem> = svc_plan
        .diff_items
        .iter()
        .filter(|item| item.op != PlanDiffOp::Unchanged)
        .collect();
    if changed_items.is_empty() {
        return String::new();
    }
    let mut out = String::from("Services:\n");
    for item in changed_items {
        let symbol = match item.op {
            PlanDiffOp::Add => "+",
            PlanDiffOp::Update => "~",
            PlanDiffOp::Remove => "-",
            PlanDiffOp::Unchanged => "=",
        };
        out.push_str(&format!(
            "  {symbol} service {}: {}\n",
            sanitize_cli_display(&item.name),
            item.detail
        ));
    }
    out
}

/// Renders the human-readable Phase 0 apply plan (including `[loopback]`/`[LAN]` badges,
/// informational folder/LAN banner, and `E1`–`E2` elevation warnings).
pub fn format_apply_plan(plan: &PlannedManifest) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Manifest: {}\nMode: reconcile declared pens (prunes unlisted items in declared pens; undeclared pens untouched)\n",
        sanitize_cli_display(&plan.manifest_display_path.display().to_string())
    ));

    if let Some(ref svc_plan) = plan.services {
        let svc_section = format_services_plan_section(svc_plan);
        if !svc_section.is_empty() {
            out.push('\n');
            out.push_str(&svc_section);
        }
    }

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

    let migration_notes = plan.all_migration_notes();
    if !migration_notes.is_empty() {
        out.push_str("\nMigration notes:\n");
        for note in migration_notes {
            out.push_str(&format!("  * {note}\n"));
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
