//! 4-phase pre-validated, single-publish, single-reload `hogman apply` reconciliation engine.
//!
//! Security boundary (`#5608`): operates strictly on `ClientStore` + `&dyn HotKeychainStore`
//! (NEVER opens `OwnerKeyVault` or touches `sk_owner`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Serialize;
use hogman_dag::{
    AuthorityState, Ed25519SecretKey, HostShareEntry, HostShareKind, HostSharesPayload,
    encrypt_and_sign_host_shares,
};
use hogman_hostd::config::LocalSharesFile;
use hogman_hostd::ssrf::DialGuard;

use crate::cli::sanitize_cli_display;
use crate::daemon::{
    ConnectBindTarget, LocalConnectsFile, default_connects_file_path, default_ipc_socket_path,
    is_daemon_lock_held, is_ipc_endpoint_present,
};
use crate::ops::{
    HostSharesCasToken, PreparedHostSharesOutcome, apply_host_shares_tx_pins,
    default_shares_file_path, default_streams_file_path, load_verified_host_context_hot_only,
    load_verified_pen_gmk, next_host_shares_seq_for_record, prepare_host_shares_tx,
    validate_and_advance_host_shares_record,
};
use crate::registry_client::RegistryClient;
use crate::service::{
    AddonServiceInstallOutcome, CommandRunner, ServiceEnv, SystemCommandRunner,
    install_addon_service, save_services_ledger, uninstall_addon_service,
};
use crate::state::{
    ClientStore, HotKeychainStore, PenLifecycleStatus, atomic_write_private,
    canonical_share_scope_key, read_regular_file_nofollow_bounded_optional,
    wipe_and_remove_private_file,
};

use super::schema::{MAX_MANIFEST_FILE_BYTES, parse_manifest_bytes};
use super::validate::{
    PenPlan, PlanDiffOp, PlannedManifest, build_and_validate_pen_plan,
    build_and_validate_services_plan, format_apply_plan, format_services_plan_section,
    select_target_pens, validate_platform_constraints,
};

/// Options for [`apply_manifest_with_io`].
#[derive(Debug, Clone, Default)]
pub struct ApplyOptions {
    /// Explicit manifest file path (defaults to exact `./hogman.toml` in CWD; never walks parents).
    pub file: Option<PathBuf>,
    /// Optional single-pen filter (`--pen <SLUG>`).
    pub pen: Option<String>,
    /// Preview plan only (zero disk writes, zero network publish).
    pub dry_run: bool,
    /// Skip interactive confirmation prompt (required for removals or `[services]` changes in non-TTY / piped-stdout / `--json` mode).
    pub yes: bool,
    /// Explicitly authorize newly introduced / retargeted security elevations.
    pub allow_unsafe: bool,
    /// Skip registry sync and `SignedHostShares` upload (local-only commit).
    pub offline: bool,
    /// True when `--json` output mode is active (forces non-interactive fail-closed confirmation gates).
    pub json: bool,
    /// Allow loopback `http://` control-plane URLs in tests.
    pub allow_insecure_http: bool,
    /// Test hook: inject a Phase 3 post-publish failure after Phase 2 succeeds to test `seq+2` rollback.
    #[cfg(test)]
    pub fail_phase3_after_publish_for_test: Option<String>,
}

/// Parses an interactive `[y/N]` confirmation answer (default `N`: empty, EOF, or anything
/// other than case-insensitive `y`/`yes` returns `false`).
pub(crate) fn parse_confirm_answer(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Interactive confirmation I/O abstraction (allows deterministic TTY, piped-stdout, and non-TTY tests).
pub trait ApplyPromptIo {
    fn is_stdin_tty(&self) -> bool;
    fn is_stdout_tty(&self) -> bool {
        self.is_stdin_tty()
    }
    /// Returns `true` only when BOTH `stdin` and `stdout` are live terminals (foreground TTY),
    /// so piped stdout fails closed instead of hanging on an interactive prompt.
    fn is_tty(&self) -> bool {
        self.is_stdin_tty() && self.is_stdout_tty()
    }
    fn print_plan(&mut self, plan_text: &str) -> anyhow::Result<()>;
    fn prompt_confirm(&mut self, prompt: &str) -> anyhow::Result<bool>;
}

/// Production stdin/stdout foreground-TTY confirmation implementation.
#[derive(Debug, Default)]
pub struct StdApplyPromptIo;

impl ApplyPromptIo for StdApplyPromptIo {
    fn is_stdin_tty(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn is_stdout_tty(&self) -> bool {
        io::stdout().is_terminal()
    }

    fn print_plan(&mut self, plan_text: &str) -> anyhow::Result<()> {
        let mut stderr = io::stderr();
        write!(stderr, "{plan_text}")?;
        stderr.flush()?;
        Ok(())
    }

    fn prompt_confirm(&mut self, prompt: &str) -> anyhow::Result<bool> {
        let mut stderr = io::stderr();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line)?;
        if read == 0 {
            return Ok(false);
        }
        Ok(parse_confirm_answer(&line))
    }
}

/// Final outcome of applying one pen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyPenStatus {
    Applied,
    Unchanged,
    Failed,
    Skipped,
    DryRun,
}

impl ApplyPenStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unchanged => "unchanged",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::DryRun => "dry_run",
        }
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Structured single-resource change item emitted in `hogman apply --json` / `--dry-run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyJsonChange {
    pub action: &'static str,
    pub name: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_badge: Option<&'static str>,
}

/// Structured security-elevation notice emitted in `hogman apply --json` / `--dry-run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyJsonElevation {
    pub pen: String,
    pub resource: String,
    pub flag: &'static str,
    pub reason: String,
    pub effective_target: String,
}

/// Structured per-pen plan and execution summary emitted in `hogman apply --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyJsonPen {
    pub pen: String,
    pub status: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_seq: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    pub registry_ahead: bool,
    pub shares: Vec<ApplyJsonChange>,
    pub listeners: Vec<ApplyJsonChange>,
    pub connects: Vec<ApplyJsonChange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub send: Vec<ApplyJsonChange>,
    pub elevations: Vec<ApplyJsonElevation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
}

/// Structured single-service change item emitted in `hogman apply --json` / `--dry-run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyJsonServiceChange {
    pub action: &'static str,
    pub name: String,
    pub exec: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub detail: String,
}

/// Structured per-service execution summary emitted in `hogman apply --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyJsonServiceOutcome {
    pub name: String,
    pub status: String,
    pub message: String,
}

/// Top-level machine-readable JSON output for `hogman apply --json` and `hogman apply --dry-run --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyJsonOutput {
    pub manifest: String,
    pub status: &'static str,
    pub dry_run: bool,
    pub declined: bool,
    pub ok: bool,
    pub elevations: Vec<ApplyJsonElevation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ApplyJsonServiceChange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub service_outcomes: Vec<ApplyJsonServiceOutcome>,
    pub pens: Vec<ApplyJsonPen>,
}

/// Final outcome of applying one managed addon service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyServiceStatus {
    Applied,
    Unchanged,
    Failed,
    Skipped,
    DryRun,
}

impl ApplyServiceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unchanged => "unchanged",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::DryRun => "dry_run",
        }
    }
}

/// Per-service execution summary in [`ApplyReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyServiceOutcome {
    pub name: String,
    pub status: ApplyServiceStatus,
    pub message: String,
}

/// Per-pen execution summary in [`ApplyReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPenOutcome {
    pub pen_slug: String,
    pub status: ApplyPenStatus,
    pub message: String,
    pub published_seq: Option<u64>,
    pub registry_ahead: bool,
}

/// Full structured report returned by [`apply_manifest_with_io`].
#[derive(Debug, Clone)]
pub struct ApplyReport {
    pub plan: PlannedManifest,
    pub plan_text: String,
    pub plan_printed: bool,
    pub dry_run: bool,
    pub declined: bool,
    pub service_outcomes: Vec<ApplyServiceOutcome>,
    pub outcomes: Vec<ApplyPenOutcome>,
}

impl ApplyReport {
    pub fn has_failure(&self) -> bool {
        self.service_outcomes
            .iter()
            .any(|o| o.status == ApplyServiceStatus::Failed)
            || self
                .outcomes
                .iter()
                .any(|o| o.status == ApplyPenStatus::Failed)
    }

    /// Projects this [`ApplyReport`] into a structured [`ApplyJsonOutput`] carrying per-pen
    /// planned `shares`, `listeners`, `connects` create/update/remove/unchanged diffs and
    /// required `elevations[]` so `hogman apply --dry-run --json` gives scripts and agents the
    /// exact same plan as human output (`#6489`).
    pub fn to_json_output(&self) -> ApplyJsonOutput {
        let plan_by_slug: BTreeMap<&str, &PenPlan> = self
            .plan
            .pens
            .iter()
            .map(|p| (p.pen_slug.as_str(), p))
            .collect();

        let map_elevation = |ev: &super::validate::ElevationItem| ApplyJsonElevation {
            pen: ev.pen_slug.clone(),
            resource: ev.resource.clone(),
            flag: ev.flag.as_str(),
            reason: ev.reason.clone(),
            effective_target: ev.effective_target.clone(),
        };

        let extract_plan_sections = |pen_plan: Option<&PenPlan>| {
            let mut shares = Vec::new();
            let mut listeners = Vec::new();
            let mut connects = Vec::new();
            let mut send = Vec::new();
            let mut elevations = Vec::new();
            let mut notices = Vec::new();
            if let Some(p) = pen_plan {
                for item in &p.diff_items {
                    let action = match item.op {
                        PlanDiffOp::Add => "create",
                        PlanDiffOp::Update => "update",
                        PlanDiffOp::Remove => "remove",
                        PlanDiffOp::Unchanged => "unchanged",
                    };
                    let change = ApplyJsonChange {
                        action,
                        name: item.name.clone(),
                        detail: item.detail.clone(),
                        target_badge: item.target_badge,
                    };
                    match item.category {
                        "share" => shares.push(change),
                        "listener" => listeners.push(change),
                        "connect" => connects.push(change),
                        "send" => send.push(change),
                        _ => {}
                    }
                }
                elevations = p.elevations.iter().map(map_elevation).collect();
                notices = p
                    .migration_notes
                    .iter()
                    .chain(p.info_highlights.iter())
                    .cloned()
                    .collect();
            }
            (shares, listeners, connects, send, elevations, notices)
        };

        let pens: Vec<ApplyJsonPen> = if self.declined && self.outcomes.is_empty() {
            self.plan
                .pens
                .iter()
                .map(|p| {
                    let (shares, listeners, connects, send, elevations, notices) =
                        extract_plan_sections(Some(p));
                    ApplyJsonPen {
                        pen: p.pen_slug.clone(),
                        status: "declined".to_owned(),
                        message: "declined by operator".to_owned(),
                        published_seq: None,
                        registry_ahead: false,
                        shares,
                        listeners,
                        connects,
                        send,
                        elevations,
                        notices,
                    }
                })
                .collect()
        } else {
            self.outcomes
                .iter()
                .map(|o| {
                    let pen_plan = plan_by_slug.get(o.pen_slug.as_str()).copied();
                    let (shares, listeners, connects, send, elevations, notices) =
                        extract_plan_sections(pen_plan);
                    ApplyJsonPen {
                        pen: o.pen_slug.clone(),
                        status: o.status.as_str().to_owned(),
                        message: o.message.clone(),
                        published_seq: o.published_seq,
                        registry_ahead: o.registry_ahead,
                        shares,
                        listeners,
                        connects,
                        send,
                        elevations,
                        notices,
                    }
                })
                .collect()
        };

        let status = if self.dry_run {
            "dry_run"
        } else if self.declined {
            "declined"
        } else if self.has_failure() {
            "failed"
        } else if !self.plan.has_any_change() {
            "unchanged"
        } else {
            "applied"
        };

        let services: Vec<ApplyJsonServiceChange> = self
            .plan
            .services
            .as_ref()
            .map(|sp| {
                sp.diff_items
                    .iter()
                    .map(|item| {
                        let action = match item.op {
                            PlanDiffOp::Add => "create",
                            PlanDiffOp::Update => "update",
                            PlanDiffOp::Remove => "remove",
                            PlanDiffOp::Unchanged => "unchanged",
                        };
                        ApplyJsonServiceChange {
                            action,
                            name: item.name.clone(),
                            exec: item.exec.clone(),
                            cwd: item.cwd.clone(),
                            detail: item.detail.clone(),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let service_outcomes: Vec<ApplyJsonServiceOutcome> =
            if self.declined && self.service_outcomes.is_empty() {
                self.plan
                    .services
                    .as_ref()
                    .map(|sp| {
                        sp.diff_items
                            .iter()
                            .filter(|item| item.op != PlanDiffOp::Unchanged)
                            .map(|item| ApplyJsonServiceOutcome {
                                name: item.name.clone(),
                                status: "declined".to_owned(),
                                message: "declined by operator".to_owned(),
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                self.service_outcomes
                    .iter()
                    .map(|o| ApplyJsonServiceOutcome {
                        name: o.name.clone(),
                        status: o.status.as_str().to_owned(),
                        message: o.message.clone(),
                    })
                    .collect()
            };

        ApplyJsonOutput {
            manifest: self.plan.manifest_display_path.display().to_string(),
            status,
            dry_run: self.dry_run,
            declined: self.declined,
            ok: !self.has_failure(),
            elevations: self
                .plan
                .all_elevations()
                .into_iter()
                .map(map_elevation)
                .collect(),
            services,
            service_outcomes,
            pens,
        }
    }

    /// Formats the deterministic per-service and per-pen status table (`@swinherd` `#6204` Q4).
    pub fn format_status_table(&self) -> String {
        let mut out = String::new();
        out.push_str("\nApply summary:\n");
        for o in &self.service_outcomes {
            if o.status == ApplyServiceStatus::Unchanged {
                continue;
            }
            out.push_str(&format!(
                "  {:<20} {:<10} {}\n",
                format!("service:{}", sanitize_cli_display(&o.name)),
                o.status.as_str(),
                o.message
            ));
        }
        let mut live_pens = Vec::new();
        for o in &self.outcomes {
            out.push_str(&format!(
                "  {:<20} {:<10} {}\n",
                sanitize_cli_display(&o.pen_slug),
                o.status.as_str(),
                o.message
            ));
            if o.status == ApplyPenStatus::Applied {
                live_pens.push(o.pen_slug.as_str());
            }
        }
        if self.has_failure() && !live_pens.is_empty() {
            out.push_str(&format!(
                "Note: earlier pen(s) already live: {} (no cross-pen rollback performed; fix the failing pen and re-run `hogman apply`).\n",
                live_pens.join(", ")
            ));
        }
        out
    }
}

struct PenRuntimeContext {
    plan: PenPlan,
    sk_host: Ed25519SecretKey,
    state: AuthorityState,
    client_opt: Option<RegistryClient>,
}

/// Executes the 4-phase declarative `hogman apply` workflow using strictly `ClientStore` +
/// `&dyn HotKeychainStore` (zero `OwnerKeyVault` access).
pub async fn apply_manifest_with_io(
    state_dir: &Path,
    keychain: &dyn HotKeychainStore,
    opts: &ApplyOptions,
    prompt_io: &mut dyn ApplyPromptIo,
) -> anyhow::Result<ApplyReport> {
    let svc_env = ServiceEnv::from_system(state_dir.to_path_buf());
    let svc_runner = SystemCommandRunner::new();
    apply_manifest_with_io_and_service_runtime(
        state_dir,
        keychain,
        opts,
        prompt_io,
        &svc_env,
        &svc_runner,
    )
    .await
}

/// Executes the 4-phase declarative `hogman apply` workflow with injectable [`ServiceEnv`] and
/// [`CommandRunner`] so unit & integration tests exercise `[services.*]` reconciliation without
/// invoking live OS service managers.
pub async fn apply_manifest_with_io_and_service_runtime(
    state_dir: &Path,
    keychain: &dyn HotKeychainStore,
    opts: &ApplyOptions,
    prompt_io: &mut dyn ApplyPromptIo,
    service_env: &ServiceEnv,
    service_runner: &dyn CommandRunner,
) -> anyhow::Result<ApplyReport> {
    // --- Phase 0: Safe read, BOM sniff, parse, platform gates, diff & elevation ---
    let manifest_path = opts
        .file
        .clone()
        .unwrap_or_else(|| PathBuf::from("hogman.toml"));

    let raw_bytes =
        read_regular_file_nofollow_bounded_optional(&manifest_path, MAX_MANIFEST_FILE_BYTES)
            .with_context(|| {
                format!(
                    "failed reading manifest '{}' safely",
                    manifest_path.display()
                )
            })?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "manifest file '{}' not found (hogman apply reads only the explicit path or ./hogman.toml in the current directory)",
                    manifest_path.display()
                )
            })?;

    let manifest = parse_manifest_bytes(&raw_bytes)?;
    let selected_pens = select_target_pens(&manifest, opts.pen.as_deref())?;

    // Windows fail-closed scope (zero registry PUT, zero local writes).
    validate_platform_constraints(&manifest, &selected_pens, cfg!(not(unix)))?;

    let canonical_manifest_path =
        std::fs::canonicalize(&manifest_path).unwrap_or_else(|_| manifest_path.clone());

    // Host-wide `[services.*]` plan (omitted when `[services]` is absent or when `--pen` targets one pen).
    let services_plan = if opts.pen.is_none() {
        match manifest.services.as_ref() {
            Some(services_map) => Some(build_and_validate_services_plan(
                state_dir,
                services_map,
                service_env,
            )?),
            None => None,
        }
    } else {
        None
    };

    let mut store_opt = if selected_pens.is_empty() {
        None
    } else if opts.dry_run {
        Some(ClientStore::open_readonly(state_dir.to_path_buf())?)
    } else {
        Some(ClientStore::open(state_dir.to_path_buf())?)
    };

    // Determine whether `hogman daemon` local IPC is currently active.
    let ipc_sock_path = default_ipc_socket_path(state_dir);
    let ipc_active = !selected_pens.is_empty()
        && is_daemon_lock_held(state_dir)
        && is_ipc_endpoint_present(&ipc_sock_path);

    // Collect existing connect binds/counts from UNTOUCHED pens (so MAX_PERSISTENT_CONNECTS_TOTAL = 64
    // and cross-pen bind uniqueness are enforced across the whole machine in Phase 0!).
    let selected_set: HashSet<&str> = selected_pens.iter().map(String::as_str).collect();
    let mut untouched_connect_binds: HashSet<ConnectBindTarget> = HashSet::new();
    let mut untouched_connect_count: usize = 0;
    if let Some(ref store) = store_opt {
        for rec in store.list_pens() {
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                continue;
            }
            if selected_set.contains(rec.pen_slug.as_str()) {
                continue;
            }
            let connects_path = default_connects_file_path(state_dir, &rec.group_id);
            if let Some(cf) = LocalConnectsFile::load_from_file_optional(&connects_path)? {
                untouched_connect_count =
                    untouched_connect_count.saturating_add(cf.connects.len());
                let dg = DialGuard::new();
                if let Ok(validated) = cf.validate_entries(&rec.device_pubkey, &dg) {
                    for vc in validated {
                        untouched_connect_binds.insert(vc.bind);
                    }
                }
            }
        }
    }

    // Track cumulative connect binds/counts across earlier targeted pens in this same manifest!
    let mut cumulative_connect_binds = untouched_connect_binds;
    let mut cumulative_connect_count = untouched_connect_count;

    let mut pen_contexts: Vec<PenRuntimeContext> = Vec::with_capacity(selected_pens.len());
    let mut plans_for_display: Vec<PenPlan> = Vec::with_capacity(selected_pens.len());

    for pen_slug in &selected_pens {
        let store = store_opt
            .as_mut()
            .expect("store opened whenever selected_pens is non-empty");
        let pen_manifest = manifest
            .pens
            .get(pen_slug)
            .expect("selected pen must exist in manifest");

        // In `--dry-run` mode, stay strictly read-only with ZERO network calls, ZERO disk writes,
        // and ZERO `.state.lock` / keychain mutations.
        let (rec, sk_host_opt, state, client_opt) = if opts.dry_run {
            let rec = crate::ops::resolve_pen(store, pen_slug)?.clone();
            if rec.is_quarantined() {
                bail!(
                    "pen '{}' is quarantined; run `hogman pen recover --pen {}` to recover ownership first",
                    rec.pen_slug,
                    rec.pen_slug
                );
            }
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                bail!("pen '{}' is not active", rec.pen_slug);
            }
            let st = store
                .load_pen_authority_log(&rec.group_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no verified local authority log found for pen '{}'",
                        rec.pen_slug
                    )
                })?;
            if st.is_frozen() {
                bail!("pen '{}' is frozen due to a security conflict", rec.pen_slug);
            }
            if st.is_pending_delete() {
                bail!("pen '{}' is pending deletion", rec.pen_slug);
            }
            (rec, None, st, None)
        } else {
            let (rec, sk_host, st, client_opt) = load_verified_host_context_hot_only(
                store,
                keychain,
                pen_slug,
                false,
                opts.offline,
                opts.allow_insecure_http,
            )
            .await?;
            (rec, Some(sk_host), st, client_opt)
        };

        let plan = build_and_validate_pen_plan(
            state_dir,
            service_env.home_dir.as_deref(),
            &rec,
            &state,
            pen_manifest,
            &cumulative_connect_binds,
            cumulative_connect_count,
        )?;

        if plan.requires_host_active && !state.is_host_active(&rec.device_pubkey) {
            bail!(
                "Hosting is not enabled on this computer for pen '{pen_slug}' (required to serve shares or listeners; connects-only pens do not require hosting)."
            );
        }

        // Accumulate this pen's validated desired connects for cross-pen collision checks against
        // subsequent pens in the same multi-pen manifest.
        let dg = DialGuard::new();
        for vc in plan
            .desired_connects_file
            .validate_entries(&rec.device_pubkey, &dg)?
        {
            cumulative_connect_binds.insert(vc.bind);
        }
        cumulative_connect_count =
            cumulative_connect_count.saturating_add(plan.desired_connects_file.connects.len());

        plans_for_display.push(plan.clone());
        if let Some(sk_host) = sk_host_opt {
            pen_contexts.push(PenRuntimeContext {
                plan,
                sk_host,
                state,
                client_opt,
            });
        }
    }

    let planned = PlannedManifest {
        manifest_display_path: canonical_manifest_path,
        services: services_plan,
        pens: plans_for_display,
    };
    let plan_text = format_apply_plan(&planned);

    if opts.dry_run {
        let service_outcomes = planned
            .services
            .as_ref()
            .map(|sp| {
                sp.diff_items
                    .iter()
                    .map(|item| ApplyServiceOutcome {
                        name: item.name.clone(),
                        status: if item.op == PlanDiffOp::Unchanged {
                            ApplyServiceStatus::Unchanged
                        } else {
                            ApplyServiceStatus::DryRun
                        },
                        message: if item.op == PlanDiffOp::Unchanged {
                            "unchanged".to_owned()
                        } else {
                            "dry-run (no changes written)".to_owned()
                        },
                    })
                    .collect()
            })
            .unwrap_or_default();
        let outcomes = planned
            .pens
            .iter()
            .map(|p| ApplyPenOutcome {
                pen_slug: p.pen_slug.clone(),
                status: if p.has_any_change() {
                    ApplyPenStatus::DryRun
                } else {
                    ApplyPenStatus::Unchanged
                },
                message: if p.has_any_change() {
                    "dry-run (no changes written)".to_owned()
                } else {
                    "unchanged".to_owned()
                },
                published_seq: None,
                registry_ahead: false,
            })
            .collect();
        return Ok(ApplyReport {
            plan: planned,
            plan_text,
            plan_printed: false,
            dry_run: true,
            declined: false,
            service_outcomes,
            outcomes,
        });
    }

    if !planned.has_any_change() {
        let service_outcomes = planned
            .services
            .as_ref()
            .map(|sp| {
                sp.diff_items
                    .iter()
                    .map(|item| ApplyServiceOutcome {
                        name: item.name.clone(),
                        status: ApplyServiceStatus::Unchanged,
                        message: "unchanged".to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let outcomes = planned
            .pens
            .iter()
            .map(|p| ApplyPenOutcome {
                pen_slug: p.pen_slug.clone(),
                status: ApplyPenStatus::Unchanged,
                message: "unchanged".to_owned(),
                published_seq: None,
                registry_ahead: false,
            })
            .collect();
        return Ok(ApplyReport {
            plan: planned,
            plan_text,
            plan_printed: false,
            dry_run: false,
            declined: false,
            service_outcomes,
            outcomes,
        });
    }

    // --- Confirmation & Widened Elevation Gate ---
    let elevations = planned.all_elevations();
    let has_elevations = !elevations.is_empty();
    let removal_count = planned.removal_count();
    let has_removals = removal_count > 0;
    let has_service_changes = planned.services.as_ref().is_some_and(|s| s.changed);
    let requires_confirmation = has_removals || has_service_changes;
    let interactive = prompt_io.is_tty() && !opts.json;
    let mut plan_printed = false;

    if !interactive {
        if has_elevations {
            if !opts.yes || !opts.allow_unsafe {
                let flags: Vec<String> = elevations
                    .iter()
                    .map(|e| format!("{}/{} ({})", e.pen_slug, e.resource, e.flag.as_str()))
                    .collect();
                bail!(
                    "manifest introduces security-sensitive elevation(s): {}; pass both --yes and --allow-unsafe to apply non-interactively (use --dry-run to preview)",
                    flags.join(", ")
                );
            }
        } else if requires_confirmation && !opts.yes {
            if has_removals {
                bail!(
                    "manifest plan removes {removal_count} item(s); non-interactive (or --json / piped-stdout) mode requires --yes to apply removals (use --dry-run to preview)"
                );
            }
            bail!(
                "non-interactive (or --json / piped-stdout) mode requires --yes to apply [services] changes (use --dry-run to preview)"
            );
        }
    } else if has_elevations && !opts.allow_unsafe {
        prompt_io.print_plan(&plan_text)?;
        plan_printed = true;
        let prompt = if has_removals {
            format!(
                "Manifest introduces security-sensitive elevation(s) and removes {removal_count} item(s) listed above. Apply anyway? [y/N] "
            )
        } else {
            "Manifest introduces security-sensitive elevation(s) listed above. Apply anyway? [y/N] "
                .to_owned()
        };
        let confirmed = prompt_io.prompt_confirm(&prompt)?;
        if !confirmed {
            return Ok(ApplyReport {
                plan: planned,
                plan_text,
                plan_printed,
                dry_run: false,
                declined: true,
                service_outcomes: Vec::new(),
                outcomes: Vec::new(),
            });
        }
    } else if requires_confirmation && !opts.yes {
        prompt_io.print_plan(&plan_text)?;
        plan_printed = true;
        let prompt = if has_removals {
            format!("Apply these changes and remove {removal_count} item(s)? [y/N] ")
        } else {
            "Apply these changes? [y/N] ".to_owned()
        };
        let confirmed = prompt_io.prompt_confirm(&prompt)?;
        if !confirmed {
            return Ok(ApplyReport {
                plan: planned,
                plan_text,
                plan_printed,
                dry_run: false,
                declined: true,
                service_outcomes: Vec::new(),
                outcomes: Vec::new(),
            });
        }
    }

    // Always emit the full resolved services plan to stderr EVEN under `--yes` so scripted
    // runs leave a visible audit trail of every added/updated/removed service's resolved
    // `exec` argv and `cwd` (`#6792`).
    if !plan_printed
        && let Some(ref svc_plan) = planned.services
        && svc_plan.changed
    {
        let resolved_services_plan = format_services_plan_section(svc_plan);
        if !resolved_services_plan.is_empty() {
            prompt_io.print_plan(&resolved_services_plan)?;
        }
    }

    // --- Reconcile `[services.*]` STRICTLY BEFORE reloading `[pens.*]` (`D-129`) ---
    let mut service_outcomes: Vec<ApplyServiceOutcome> = Vec::new();
    let mut services_failed = false;

    if let Some(ref svc_plan) = planned.services {
        let mut live_ledger = svc_plan.existing_ledger.clone();

        for item in &svc_plan.diff_items {
            if item.op == PlanDiffOp::Unchanged {
                service_outcomes.push(ApplyServiceOutcome {
                    name: item.name.clone(),
                    status: ApplyServiceStatus::Unchanged,
                    message: "unchanged".to_owned(),
                });
            }
        }

        if svc_plan.changed {
            for name in &svc_plan.to_remove {
                if services_failed {
                    service_outcomes.push(ApplyServiceOutcome {
                        name: name.clone(),
                        status: ApplyServiceStatus::Skipped,
                        message: "skipped after earlier service failure".to_owned(),
                    });
                    continue;
                }
                match uninstall_addon_service(service_env, service_runner, name) {
                    Ok(out) => {
                        live_ledger.services.remove(name);
                        if let Err(err) = save_services_ledger(state_dir, &live_ledger) {
                            services_failed = true;
                            service_outcomes.push(ApplyServiceOutcome {
                                name: name.clone(),
                                status: ApplyServiceStatus::Failed,
                                message: format!("removed OS unit but failed persisting services.json: {err}"),
                            });
                        } else {
                            service_outcomes.push(ApplyServiceOutcome {
                                name: name.clone(),
                                status: ApplyServiceStatus::Applied,
                                message: format!("removed ({})", out.detail),
                            });
                        }
                    }
                    Err(err) => {
                        services_failed = true;
                        service_outcomes.push(ApplyServiceOutcome {
                            name: name.clone(),
                            status: ApplyServiceStatus::Failed,
                            message: format!("failed removing addon service: {err}"),
                        });
                    }
                }
            }

            for (name, spec) in &svc_plan.to_install {
                if services_failed {
                    service_outcomes.push(ApplyServiceOutcome {
                        name: name.clone(),
                        status: ApplyServiceStatus::Skipped,
                        message: "skipped after earlier service failure".to_owned(),
                    });
                    continue;
                }
                match install_addon_service(service_env, service_runner, name, spec) {
                    Ok(AddonServiceInstallOutcome::Installed {
                        label,
                        started,
                        note,
                        ..
                    }) => {
                        live_ledger.services.insert(name.clone(), spec.clone());
                        if let Err(err) = save_services_ledger(state_dir, &live_ledger) {
                            services_failed = true;
                            service_outcomes.push(ApplyServiceOutcome {
                                name: name.clone(),
                                status: ApplyServiceStatus::Failed,
                                message: format!(
                                    "installed {label} but failed persisting services.json: {err}"
                                ),
                            });
                        } else {
                            let mut msg = if started {
                                format!("installed and started ({label})")
                            } else {
                                format!("installed ({label})")
                            };
                            if let Some(n) = note {
                                msg.push_str(&format!(" — {n}"));
                            }
                            service_outcomes.push(ApplyServiceOutcome {
                                name: name.clone(),
                                status: ApplyServiceStatus::Applied,
                                message: msg,
                            });
                        }
                    }
                    Ok(AddonServiceInstallOutcome::Skipped { reason, .. }) => {
                        service_outcomes.push(ApplyServiceOutcome {
                            name: name.clone(),
                            status: ApplyServiceStatus::Skipped,
                            message: format!("skipped ({reason})"),
                        });
                    }
                    Err(err) => {
                        services_failed = true;
                        service_outcomes.push(ApplyServiceOutcome {
                            name: name.clone(),
                            status: ApplyServiceStatus::Failed,
                            message: format!("failed installing addon service: {err}"),
                        });
                    }
                }
            }
        }
    }

    // --- Phases 1, 2, 3 per pen in deterministic sorted order (stop-and-report on first failure) ---
    let mut outcomes: Vec<ApplyPenOutcome> = Vec::with_capacity(pen_contexts.len());
    let mut stop_remaining = services_failed;

    for ctx in pen_contexts {
        if stop_remaining {
            outcomes.push(ApplyPenOutcome {
                pen_slug: ctx.plan.pen_slug.clone(),
                status: ApplyPenStatus::Skipped,
                message: if services_failed {
                    "skipped after earlier service failure".to_owned()
                } else {
                    "skipped after earlier pen failure".to_owned()
                },
                published_seq: None,
                registry_ahead: false,
            });
            continue;
        }
        if !ctx.plan.has_any_change() {
            outcomes.push(ApplyPenOutcome {
                pen_slug: ctx.plan.pen_slug.clone(),
                status: ApplyPenStatus::Unchanged,
                message: "unchanged".to_owned(),
                published_seq: None,
                registry_ahead: false,
            });
            continue;
        }

        let store = store_opt
            .as_mut()
            .expect("store opened whenever pen_contexts is non-empty");
        let outcome = apply_single_pen(
            state_dir,
            store,
            keychain,
            ctx,
            ipc_active,
            opts,
        )
        .await;
        if outcome.status == ApplyPenStatus::Failed {
            stop_remaining = true;
        }
        outcomes.push(outcome);
    }

    Ok(ApplyReport {
        plan: planned,
        plan_text,
        plan_printed,
        dry_run: false,
        declined: false,
        service_outcomes,
        outcomes,
    })
}

async fn apply_single_pen(
    state_dir: &Path,
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    ctx: PenRuntimeContext,
    ipc_active: bool,
    opts: &ApplyOptions,
) -> ApplyPenOutcome {
    let pen_slug = ctx.plan.pen_slug.clone();
    let gid = ctx.plan.group_id;
    let device_pubkey = ctx.plan.device_pubkey;
    let current_gmk_epoch = ctx.state.gmk_epoch();

    // --- Phase 1: Pre-Publish Live Daemon Validation (`ValidatePenConfig`) ---
    let daemon_ipc_sock = if ipc_active {
        let sock = default_ipc_socket_path(state_dir);
        match crate::daemon::validate_pen_config_via_daemon_ipc(
            &sock,
            gid.to_hex(),
            ctx.plan.desired_shares_file.shares.clone(),
            ctx.plan.desired_streams_file.streams.clone(),
            ctx.plan.desired_connects_file.connects.clone(),
        )
        .await
        {
            Ok(()) => Some(sock),
            Err(crate::daemon::DaemonIpcError::DaemonRejected(reason)) => {
                return ApplyPenOutcome {
                    pen_slug,
                    status: ApplyPenStatus::Failed,
                    message: format!("rejected by hogman daemon pre-publish validation: {reason}"),
                    published_seq: None,
                    registry_ahead: false,
                };
            }
            Err(crate::daemon::DaemonIpcError::LocalIpc(reason)) => {
                // Fail closed if daemon.lock is actively held so we never silently bypass live validation.
                if is_daemon_lock_held(state_dir) {
                    return ApplyPenOutcome {
                        pen_slug,
                        status: ApplyPenStatus::Failed,
                        message: format!(
                            "failed pre-publish validation against running hogman daemon: {reason}"
                        ),
                        published_seq: None,
                        registry_ahead: false,
                    };
                }
                None
            }
        }
    } else {
        None
    };

    // --- Phase 2: Single Idempotent `SignedHostShares` Publish (outside `.state.lock`) ---
    let mut published_seq: Option<u64> = None;
    let mut published_cas: Option<HostSharesCasToken> = None;
    let mut prior_entries_for_rollback: Vec<HostShareEntry> = Vec::new();
    let mut gmk_for_rollback: Option<hogman_dag::Gmk> = None;

    if ctx.plan.published_metadata_changed && !opts.offline {
        let Some(ref client) = ctx.client_opt else {
            return ApplyPenOutcome {
                pen_slug,
                status: ApplyPenStatus::Failed,
                message: "registry client unavailable while online publish is required".to_owned(),
                published_seq: None,
                registry_ahead: false,
            };
        };
        let gmk = match load_verified_pen_gmk(keychain, &ctx.state) {
            Ok(g) => g,
            Err(err) => {
                return ApplyPenOutcome {
                    pen_slug,
                    status: ApplyPenStatus::Failed,
                    message: format!("failed loading pen GMK: {err}"),
                    published_seq: None,
                    registry_ahead: false,
                };
            }
        };

        let prep = prepare_host_shares_tx(
            store,
            &gmk,
            &ctx.sk_host,
            &ctx.state,
            gid,
            device_pubkey,
            "publish host shares",
            true,
            |_current_rec, _root_dir| Ok((ctx.plan.desired_host_entries.clone(), ())),
        );

        match prep {
            Ok(PreparedHostSharesOutcome::AlreadyCurrent { prior_entries, .. }) => {
                prior_entries_for_rollback = prior_entries;
            }
            Ok(PreparedHostSharesOutcome::Ready(tx)) => {
                prior_entries_for_rollback = tx.prior_entries;
                if let Err(err) = client.put_host_shares(&ctx.sk_host, &gid, &tx.signed).await {
                    return ApplyPenOutcome {
                        pen_slug,
                        status: ApplyPenStatus::Failed,
                        message: format!(
                            "registry PUT /host-shares failed (local disk untouched): {err}"
                        ),
                        published_seq: None,
                        registry_ahead: false,
                    };
                }
                published_cas = Some(tx.cas);
                published_seq = Some(tx.shares_seq);
                gmk_for_rollback = Some(gmk);
            }
            Err(err) => {
                return ApplyPenOutcome {
                    pen_slug,
                    status: ApplyPenStatus::Failed,
                    message: format!("failed preparing SignedHostShares publish: {err}"),
                    published_seq: None,
                    registry_ahead: false,
                };
            }
        }
    }

    // --- Phase 3: Snapshot previous local files, single `.state.lock` atomic commit, reload ---
    let shares_path = default_shares_file_path(state_dir, &gid);
    let streams_path = default_streams_file_path(state_dir, &gid);
    let connects_path = default_connects_file_path(state_dir, &gid);
    let mut rb = Phase3RollbackCtx {
        ctx: &ctx,
        shares_path: &shares_path,
        streams_path: &streams_path,
        connects_path: &connects_path,
        prev_shares_bytes: None,
        prev_streams_bytes: None,
        prev_connects_bytes: None,
        published_seq,
        prior_entries: &prior_entries_for_rollback,
        gmk_for_rollback: gmk_for_rollback.as_ref(),
        daemon_ipc_sock: daemon_ipc_sock.as_deref(),
    };

    rb.prev_shares_bytes = match read_optional_existing_bytes(&shares_path) {
        Ok(b) => b,
        Err(err) => {
            return rb
                .abort(store, format!("failed snapshotting shares.json before commit: {err}"))
                .await;
        }
    };
    rb.prev_streams_bytes = match read_optional_existing_bytes(&streams_path) {
        Ok(b) => b,
        Err(err) => {
            return rb
                .abort(store, format!("failed snapshotting streams.json before commit: {err}"))
                .await;
        }
    };
    rb.prev_connects_bytes = match read_optional_existing_bytes(&connects_path) {
        Ok(b) => b,
        Err(err) => {
            return rb
                .abort(store, format!("failed snapshotting connects.json before commit: {err}"))
                .await;
        }
    };

    #[cfg(test)]
    if let Some(ref injected_err) = opts.fail_phase3_after_publish_for_test {
        return rb.abort(store, injected_err.clone()).await;
    }

    let connects_bytes = match serde_json::to_vec_pretty(&ctx.plan.desired_connects_file) {
        Ok(b) => b,
        Err(err) => {
            return rb
                .abort(store, format!("failed serializing connects.json: {err}"))
                .await;
        }
    };
    let shares_bytes = match serde_json::to_vec_pretty(&ctx.plan.desired_shares_file) {
        Ok(b) => b,
        Err(err) => {
            return rb
                .abort(store, format!("failed serializing shares.json: {err}"))
                .await;
        }
    };
    let streams_bytes = match serde_json::to_vec_pretty(&ctx.plan.desired_streams_file) {
        Ok(b) => b,
        Err(err) => {
            return rb
                .abort(store, format!("failed serializing streams.json: {err}"))
                .await;
        }
    };

    let write_connects = ctx.plan.connects_changed
        || (rb.prev_connects_bytes.is_none() && !ctx.plan.desired_connects_file.connects.is_empty());
    let write_shares = ctx.plan.shares_changed
        || (rb.prev_shares_bytes.is_none() && !ctx.plan.desired_shares_file.shares.is_empty());
    let write_streams = ctx.plan.streams_changed
        || (rb.prev_streams_bytes.is_none() && !ctx.plan.desired_streams_file.streams.is_empty());
    let web_folder_scope_keys: Vec<String> = ctx
        .plan
        .desired_host_entries
        .iter()
        .filter(|e| matches!(e.kind, HostShareKind::Web | HostShareKind::Folder))
        .map(|e| canonical_share_scope_key(&e.slug))
        .collect();

    let commit_res = store.mutate_pen_with_log_if_current_and_locked_post_commit(
        &gid,
        &ctx.state,
        |updated_rec| {
            validate_and_advance_host_shares_record(
                updated_rec,
                &ctx.state,
                device_pubkey,
                published_cas,
                "commit",
            )?;
            Ok(())
        },
        |updated_rec, _root_dir| {
            // Write connects -> shares -> streams atomically via atomic_write_private (0600 / Windows PROTECTED_DACL).
            let mut wrote_connects = false;
            let mut wrote_shares = false;
            if write_connects {
                atomic_write_private(&connects_path, &connects_bytes)?;
                wrote_connects = true;
            }
            if write_shares {
                if let Err(err) = hogman_hostd::config::preserve_v1_backup_before_v2_overwrite(
                    &shares_path,
                    hogman_hostd::config::MAX_LOCAL_SHARES_FILE_BYTES,
                ) {
                    if wrote_connects {
                        let _ = restore_file_bytes(&connects_path, rb.prev_connects_bytes.as_deref());
                    }
                    return Err(crate::CliError::Config(err.to_string()));
                }
                if let Err(err) = atomic_write_private(&shares_path, &shares_bytes) {
                    if wrote_connects {
                        let _ = restore_file_bytes(&connects_path, rb.prev_connects_bytes.as_deref());
                    }
                    return Err(err);
                }
                wrote_shares = true;
            }
            if write_streams {
                if let Err(err) = hogman_hostd::config::preserve_v1_backup_before_v2_overwrite(
                    &streams_path,
                    hogman_hostd::config::MAX_LOCAL_STREAMS_FILE_BYTES,
                ) {
                    if wrote_shares {
                        let _ = restore_file_bytes(&shares_path, rb.prev_shares_bytes.as_deref());
                    }
                    if wrote_connects {
                        let _ = restore_file_bytes(&connects_path, rb.prev_connects_bytes.as_deref());
                    }
                    return Err(crate::CliError::Config(err.to_string()));
                }
                if let Err(err) = atomic_write_private(&streams_path, &streams_bytes) {
                    if wrote_shares {
                        let _ = restore_file_bytes(&shares_path, rb.prev_shares_bytes.as_deref());
                    }
                    if wrote_connects {
                        let _ = restore_file_bytes(&connects_path, rb.prev_connects_bytes.as_deref());
                    }
                    return Err(err);
                }
            }

            // Persist local host shares sequence & pins when metadata changed (online OR offline).
            let effective_seq = if let Some(seq_next) = published_seq {
                Some(seq_next)
            } else if ctx.plan.published_metadata_changed && opts.offline {
                Some(next_host_shares_seq_for_record(
                    updated_rec,
                    device_pubkey,
                    current_gmk_epoch,
                )?)
            } else {
                None
            };

            if let Some(seq_val) = effective_seq {
                apply_host_shares_tx_pins(
                    updated_rec,
                    &ctx.state,
                    device_pubkey,
                    current_gmk_epoch,
                    seq_val,
                    ctx.plan.desired_host_entries.clone(),
                    &web_folder_scope_keys,
                    false,
                );
            }
            Ok(effective_seq)
        },
    );

    let committed_seq = match commit_res {
        Ok((_, seq_opt)) => seq_opt,
        Err(err) => {
            return rb
                .abort(store, format!("Phase 3 local commit failed: {err}"))
                .await;
        }
    };

    // --- Platform Reload Dispatch ---
    if let Some(ref sock) = daemon_ipc_sock {
        if let Err(reload_err) =
            crate::daemon::reload_pen_config_via_daemon_ipc(sock, gid.to_hex()).await
        {
            return rb
                .abort(store, format!("hogman daemon ReloadPenConfig failed: {reload_err}"))
                .await;
        }
        return ApplyPenOutcome {
            pen_slug,
            status: ApplyPenStatus::Applied,
            message: "applied (reloaded hogman daemon)".to_owned(),
            published_seq: committed_seq,
            registry_ahead: false,
        };
    }

    ApplyPenOutcome {
        pen_slug,
        status: ApplyPenStatus::Applied,
        message: "saved; no running hogman daemon found — nothing has reloaded these changes yet"
            .to_owned(),
        published_seq: committed_seq,
        registry_ahead: false,
    }
}

struct Phase3RollbackCtx<'a> {
    ctx: &'a PenRuntimeContext,
    shares_path: &'a Path,
    streams_path: &'a Path,
    connects_path: &'a Path,
    prev_shares_bytes: Option<Vec<u8>>,
    prev_streams_bytes: Option<Vec<u8>>,
    prev_connects_bytes: Option<Vec<u8>>,
    published_seq: Option<u64>,
    prior_entries: &'a [HostShareEntry],
    gmk_for_rollback: Option<&'a hogman_dag::Gmk>,
    daemon_ipc_sock: Option<&'a Path>,
}

impl Phase3RollbackCtx<'_> {
    async fn abort(&self, store: &mut ClientStore, cause: String) -> ApplyPenOutcome {
        run_phase3_rollback(
            store,
            self.ctx,
            self.shares_path,
            self.streams_path,
            self.connects_path,
            self.prev_shares_bytes.as_deref(),
            self.prev_streams_bytes.as_deref(),
            self.prev_connects_bytes.as_deref(),
            self.published_seq,
            self.prior_entries,
            self.gmk_for_rollback,
            self.daemon_ipc_sock,
            cause,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_phase3_rollback(
    store: &mut ClientStore,
    ctx: &PenRuntimeContext,
    shares_path: &Path,
    streams_path: &Path,
    connects_path: &Path,
    prev_shares_bytes: Option<&[u8]>,
    prev_streams_bytes: Option<&[u8]>,
    prev_connects_bytes: Option<&[u8]>,
    published_seq: Option<u64>,
    prior_entries: &[HostShareEntry],
    gmk_for_rollback: Option<&hogman_dag::Gmk>,
    daemon_ipc_sock: Option<&Path>,
    cause: String,
) -> ApplyPenOutcome {
    let pen_slug = ctx.plan.pen_slug.clone();
    let gid = ctx.plan.group_id;
    let device_pubkey = ctx.plan.device_pubkey;
    let current_gmk_epoch = ctx.state.gmk_epoch();

    // 1. Restore local JSON files atomically.
    let _ = restore_file_bytes(connects_path, prev_connects_bytes);
    let _ = restore_file_bytes(shares_path, prev_shares_bytes);
    let _ = restore_file_bytes(streams_path, prev_streams_bytes);

    if let Some(sock) = daemon_ipc_sock {
        let _ = crate::daemon::reload_pen_config_via_daemon_ipc(sock, gid.to_hex()).await;
    }

    // 2. If Phase 2 already published at `seq_next`, ALWAYS persist the monotonic floor
    //    `local_host_shares_seq = max(local_host_shares_seq, seq_next)` (even after concurrent
    //    writer conflicts!) and publish a NEW rollback blob at `rollback_seq = max_seq + 1`
    //    (`prev_seq + 2`, NEVER replaying `prev_seq`).
    if let Some(seq_next) = published_seq {
        let floor_res = store.mutate_pen_with_log_if_current_and_locked_post_commit(
            &gid,
            &ctx.state,
            |rec| {
                if rec.gmk_epoch != current_gmk_epoch {
                    rec.reset_host_shares_for_new_epoch();
                    rec.gmk_epoch = current_gmk_epoch;
                }
                Ok(())
            },
            |rec, _| {
                rec.local_host_shares_seq = rec.local_host_shares_seq.max(seq_next);
                let pinned_seq = rec
                    .host_shares_pins
                    .get(&device_pubkey)
                    .filter(|(ep, _)| *ep == current_gmk_epoch)
                    .map_or(0, |(_, s)| *s);
                Ok(rec.local_host_shares_seq.max(pinned_seq))
            },
        );

        let highest_seq = match floor_res {
            Ok((_, seq)) => seq.max(seq_next),
            Err(_) => seq_next,
        };
        let rollback_seq = highest_seq.saturating_add(1);

        if let (Some(client), Some(gmk)) = (&ctx.client_opt, gmk_for_rollback) {
            let rollback_payload = HostSharesPayload {
                group_id: gid,
                host_pubkey: device_pubkey,
                gmk_epoch: current_gmk_epoch,
                shares_seq: rollback_seq,
                shares: prior_entries.to_vec(),
            };
            match encrypt_and_sign_host_shares(gmk, &ctx.sk_host, &rollback_payload) {
                Ok(signed_rb) => {
                    match client.put_host_shares(&ctx.sk_host, &gid, &signed_rb).await {
                        Ok(_) => {
                            let _ = store.mutate_pen_with_log_if_current_and_locked_post_commit(
                                &gid,
                                &ctx.state,
                                |rec| {
                                    if rec.gmk_epoch != current_gmk_epoch {
                                        rec.reset_host_shares_for_new_epoch();
                                        rec.gmk_epoch = current_gmk_epoch;
                                    }
                                    Ok(())
                                },
                                |rec, _| {
                                    rec.local_host_shares_seq =
                                        rec.local_host_shares_seq.max(rollback_seq);
                                    rec.host_shares_pins
                                        .insert(device_pubkey, (current_gmk_epoch, rollback_seq));
                                    rec.cached_host_shares
                                        .insert(device_pubkey, prior_entries.to_vec());
                                    Ok(())
                                },
                            );
                            return ApplyPenOutcome {
                                pen_slug,
                                status: ApplyPenStatus::Failed,
                                message: format!(
                                    "{cause}; local files restored and registry rolled back at seq {rollback_seq}"
                                ),
                                published_seq: Some(rollback_seq),
                                registry_ahead: false,
                            };
                        }
                        Err(rb_err) => {
                            return ApplyPenOutcome {
                                pen_slug: pen_slug.clone(),
                                status: ApplyPenStatus::Failed,
                                message: format!(
                                    "CRITICAL: registry is ahead of local disk for pen '{pen_slug}' ({cause}; published seq {seq_next}, rollback PUT at seq {rollback_seq} failed: {rb_err}). Re-run `hogman apply` or `hogman share remove` to reconcile."
                                ),
                                published_seq: Some(seq_next),
                                registry_ahead: true,
                            };
                        }
                    }
                }
                Err(sign_err) => {
                    return ApplyPenOutcome {
                        pen_slug: pen_slug.clone(),
                        status: ApplyPenStatus::Failed,
                        message: format!(
                            "CRITICAL: registry is ahead of local disk for pen '{pen_slug}' ({cause}; published seq {seq_next}, failed signing rollback at seq {rollback_seq}: {sign_err}). Re-run `hogman apply` or `hogman share remove` to reconcile."
                        ),
                        published_seq: Some(seq_next),
                        registry_ahead: true,
                    };
                }
            }
        }
    }

    ApplyPenOutcome {
        pen_slug,
        status: ApplyPenStatus::Failed,
        message: format!("{cause}; local files restored"),
        published_seq: None,
        registry_ahead: false,
    }
}

fn read_optional_existing_bytes(path: &Path) -> crate::Result<Option<Vec<u8>>> {
    read_regular_file_nofollow_bounded_optional(path, MAX_MANIFEST_FILE_BYTES)
}

fn restore_file_bytes(path: &Path, prev: Option<&[u8]>) -> crate::Result<()> {
    match prev {
        Some(bytes) => atomic_write_private(path, bytes),
        None => wipe_and_remove_private_file(path),
    }
}

// Keep unused imports clean on non-unix targets.
const _: fn() -> BTreeMap<String, LocalSharesFile> = BTreeMap::new;
