//! Headless, mobile-clean ownership recovery session state machine (`D-134`).
//!
//! Zero TTY, clap, ratatui, or desktop-platform dependencies. Desktop callers (`hogman-cli`)
//! hand [`FreshRecoverySession::into_plan`] or [`StagedRecoverySession`] to `hogman_host_ops`
//! (preserving local host-share republishing); mobile callers execute directly via
//! `hogman_client_ops::ops::*`.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::bail;
use hogman_client_core::sanitize_cli_display;
use hogman_dag::{
    Ed25519PublicKey, RecoveryPhrase, normalize_and_validate_device_name, normalize_member_handle,
    normalize_member_handle_for_write,
};
use url::Url;

use crate::ops::resolve_pen;
use crate::state::{ClientStore, OwnerCustodyKind, OwnerKeyVaultStore, PenClientRecord};

use super::{
    BlankMachineEnrollConfig, RecoverRotateOwnerPlan, RecoveryDeviceSummary,
    RecoveryRevocationPolicy, StagedRecoveryState, plan_blank_machine_recovery,
    plan_recover_rotate_owner_with_options,
};

/// Explicit device revocation mode (`--stolen`, `--revoke`, or `--revoke-none`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryModeSpec {
    Stolen,
    Revoke(BTreeSet<Ed25519PublicKey>),
    RevokeNone,
}

impl RecoveryModeSpec {
    pub fn initial_policy(mode: Option<&Self>) -> RecoveryRevocationPolicy {
        match mode {
            Some(Self::Stolen) => RecoveryRevocationPolicy::Stolen,
            Some(Self::Revoke(set)) => RecoveryRevocationPolicy::Surgical {
                revoked_devices: set.clone(),
            },
            Some(Self::RevokeNone) | None => RecoveryRevocationPolicy::Surgical {
                revoked_devices: BTreeSet::new(),
            },
        }
    }
}

/// Inputs checked by [`validate_recovery_pre_plan_gate`] before reading the recovery phrase or
/// performing network I/O.
#[derive(Debug, Clone, Default)]
pub struct RecoveryGateInput<'a> {
    pub stolen: bool,
    pub revoke: &'a [String],
    pub revoke_none: bool,
    pub dry_run: bool,
    pub yes: bool,
    pub lock: bool,
    pub no_lock: bool,
    pub password_file_is_stdin: bool,
    pub registry: Option<&'a Url>,
    pub interactive: bool,
}

/// Enforces mutual-exclusion, stdin-conflict, non-interactive fail-closed, and `dev-client`
/// isolation rules before prompting for the 24-word recovery phrase.
pub fn validate_recovery_pre_plan_gate(
    input: &RecoveryGateInput<'_>,
) -> anyhow::Result<Option<RecoveryModeSpec>> {
    if input.lock && input.no_lock {
        bail!("--lock and --no-lock cannot be combined");
    }
    if input.password_file_is_stdin {
        bail!(
            "cannot use --password-file - with 'hogman pen recover' because stdin is used for the 24-word recovery phrase; pass a 0600 file path instead"
        );
    }

    let mode_count = usize::from(input.stolen)
        + usize::from(input.revoke_none)
        + usize::from(!input.revoke.is_empty());
    if mode_count > 1 {
        bail!("--stolen, --revoke, and --revoke-none cannot be combined");
    }

    let explicit_mode = if input.stolen {
        Some(RecoveryModeSpec::Stolen)
    } else if input.revoke_none {
        Some(RecoveryModeSpec::RevokeNone)
    } else if !input.revoke.is_empty() {
        let mut parsed = BTreeSet::new();
        for raw_pk in input.revoke {
            let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
            pk.validate()?;
            parsed.insert(pk);
        }
        Some(RecoveryModeSpec::Revoke(parsed))
    } else {
        None
    };

    if !input.interactive {
        if explicit_mode.is_none() {
            bail!(
                "non-interactive (or --json / piped-stdout) recovery requires an explicit mode: pass --stolen, --revoke <pubkey>..., or --revoke-none"
            );
        }
        if !input.dry_run && !input.yes {
            bail!(
                "non-interactive recovery requires --yes (or pass --dry-run to preview without signing)"
            );
        }
    } else if input.yes && explicit_mode.is_none() {
        bail!("--yes requires an explicit mode (--stolen, --revoke <pubkey>..., or --revoke-none)");
    }

    if let Some(reg_url) = input.registry {
        crate::dev_guard::reject_prod_url_in_dev_client("registry", reg_url)?;
    }
    Ok(explicit_mode)
}

pub fn is_owner_device_summary(
    dev: &RecoveryDeviceSummary,
    owner_handle: Option<&str>,
    degraded_pubkey_only: bool,
) -> bool {
    if dev.is_local_device {
        return true;
    }
    if degraded_pubkey_only {
        return false;
    }
    owner_handle.is_some_and(|expected| {
        dev.handle
            .as_deref()
            .and_then(|h| normalize_member_handle(h).ok())
            .is_some_and(|h| h == expected)
    })
}

pub fn resolve_owner_sort_handle(
    plan: &RecoverRotateOwnerPlan,
    all_devices: &[RecoveryDeviceSummary],
) -> Option<String> {
    plan.owner_inheritable_handle.clone().or_else(|| {
        all_devices
            .iter()
            .find(|d| d.is_local_device)
            .and_then(|d| d.handle.as_deref())
            .and_then(|h| normalize_member_handle(h).ok())
    })
}

pub fn sort_recovery_devices(
    devices: &mut [RecoveryDeviceSummary],
    owner_handle: Option<&str>,
    degraded_pubkey_only: bool,
) {
    devices.sort_by(|a, b| {
        let tier = |d: &RecoveryDeviceSummary| -> u8 {
            if d.is_local_device {
                0
            } else if is_owner_device_summary(d, owner_handle, degraded_pubkey_only) {
                1
            } else {
                2
            }
        };
        tier(a)
            .cmp(&tier(b))
            .then_with(|| a.handle.cmp(&b.handle))
            .then_with(|| a.device_name.cmp(&b.device_name))
            .then_with(|| a.device_pubkey.as_bytes().cmp(b.device_pubkey.as_bytes()))
    });
}

pub fn requires_flagged_revoke_prompt(
    dev: &RecoveryDeviceSummary,
    degraded_pubkey_only: bool,
) -> bool {
    degraded_pubkey_only || (!dev.is_local_device && !dev.risk_flags.is_empty())
}

pub fn is_host_flagged_for_grant(
    host: &RecoveryDeviceSummary,
    is_blank_machine: bool,
    degraded_pubkey_only: bool,
) -> bool {
    degraded_pubkey_only || is_blank_machine || !host.risk_flags.is_empty()
}

pub fn normalize_fingerprint_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn parse_known_revoke_selection(
    raw_line: &str,
    all_devices: &[RecoveryDeviceSummary],
) -> anyhow::Result<Vec<Ed25519PublicKey>> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut selected = Vec::new();
    for token in trimmed
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
    {
        if let Ok(idx) = token.parse::<usize>()
            && (1..=all_devices.len()).contains(&idx)
        {
            selected.push(all_devices[idx - 1].device_pubkey);
            continue;
        }
        if let Ok(pk) = Ed25519PublicKey::from_hex(token)
            && all_devices.iter().any(|d| d.device_pubkey == pk)
        {
            selected.push(pk);
            continue;
        }
        let norm_tok = normalize_fingerprint_token(token);
        let fp_matches: Vec<Ed25519PublicKey> = all_devices
            .iter()
            .filter(|d| normalize_fingerprint_token(&d.fingerprint) == norm_tok)
            .map(|d| d.device_pubkey)
            .collect();
        if fp_matches.len() == 1 {
            selected.push(fp_matches[0]);
            continue;
        }
        bail!(
            "unrecognized device selector '{}' (enter index 1-{}, fingerprint, 64-hex pubkey, or Enter for none)",
            sanitize_cli_display(token),
            all_devices.len()
        );
    }
    Ok(selected)
}

#[derive(Debug, Clone)]
pub struct RecoveryPlanRequest<'a> {
    pub pen: Option<&'a str>,
    pub explicit_mode: Option<RecoveryModeSpec>,
    pub registry_override: Option<&'a Url>,
    pub default_registry_url: Url,
    pub authority_log: Option<&'a Path>,
    pub offline: bool,
    pub allow_insecure_http: bool,
    pub clear_retired_handles: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlankEnrollPreview {
    pub handle: Option<String>,
    pub inherited_owner_handle: bool,
    pub device_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NonInteractiveHostPartition {
    pub confirmed_surviving_hosts: BTreeSet<Ed25519PublicKey>,
    pub skipped_flagged_hosts: Vec<RecoveryDeviceSummary>,
}

#[derive(Debug, Clone)]
pub struct StagedRecoverySession {
    pub plan: RecoverRotateOwnerPlan,
    pub staged: StagedRecoveryState,
    pub existing_record: Option<PenClientRecord>,
}

#[derive(Debug, Clone)]
pub struct FreshRecoverySession {
    plan: RecoverRotateOwnerPlan,
    existing_record: Option<PenClientRecord>,
}

#[derive(Debug, Clone)]
pub enum RecoverySession {
    StagedResume(Box<StagedRecoverySession>),
    Fresh(Box<FreshRecoverySession>),
}

/// Plans ownership recovery (enrolled pen lookup, `pk_recovery` local match, or blank-machine
/// online fallback) and detects any interrupted crash-resumable staged recovery.
pub async fn plan_recovery_session(
    store: &ClientStore,
    req: &RecoveryPlanRequest<'_>,
    phrase: &RecoveryPhrase,
) -> anyhow::Result<RecoverySession> {
    let initial_policy = RecoveryModeSpec::initial_policy(req.explicit_mode.as_ref());
    let pk_recovery = phrase.derive_secrets().pk_recovery();

    let local_rec = match req.pen {
        Some(pen_arg) => resolve_pen(store, pen_arg).ok().cloned(),
        None => {
            let mut matches: Vec<PenClientRecord> = store
                .list_pens()
                .into_iter()
                .filter(|r| r.pk_recovery == pk_recovery)
                .cloned()
                .collect();
            if matches.len() > 1 {
                bail!(
                    "multiple local pens match this 24-word recovery phrase; specify --pen <slug> explicitly"
                );
            }
            matches.pop()
        }
    };

    let (plan, existing_record) = if let Some(rec) = local_rec {
        if let Some(reg_override) = req.registry_override
            && reg_override.as_str().trim_end_matches('/') != rec.registry_url.as_str().trim_end_matches('/')
        {
            bail!(
                "--registry '{}' does not match pinned registry '{}' for already-enrolled pen '{}'; omit --registry for enrolled recovery",
                reg_override, rec.registry_url, sanitize_cli_display(&rec.pen_slug)
            );
        }
        let plan = Box::pin(plan_recover_rotate_owner_with_options(
            store, &rec.pen_slug, phrase, initial_policy, req.authority_log, req.offline,
            req.allow_insecure_http, req.clear_retired_handles,
        )).await?;
        (plan, Some(rec))
    } else {
        if req.offline || req.authority_log.is_some() {
            match req.pen {
                Some(pen_arg) => bail!(
                    "pen '{}' not found in local state (blank-machine recovery requires online registry access without --offline or --authority-log)",
                    sanitize_cli_display(pen_arg)
                ),
                None => bail!("no local pen matches this 24-word recovery phrase (blank-machine recovery requires online registry access without --offline or --authority-log)"),
            }
        }
        let registry_url = req.registry_override.cloned().unwrap_or_else(|| req.default_registry_url.clone());
        crate::dev_guard::reject_prod_url_in_dev_client("registry", &registry_url)?;
        let plan = Box::pin(plan_blank_machine_recovery(
            store, registry_url, phrase, initial_policy, req.pen, req.allow_insecure_http,
            req.clear_retired_handles,
        )).await?;
        (plan, None)
    };

    if let Some(staged) = plan.staged_resume().cloned() {
        return Ok(RecoverySession::StagedResume(Box::new(StagedRecoverySession { plan, staged, existing_record })));
    }
    Ok(RecoverySession::Fresh(Box::new(FreshRecoverySession { plan, existing_record })))
}

impl FreshRecoverySession {
    pub fn plan(&self) -> &RecoverRotateOwnerPlan { &self.plan }
    pub fn into_plan(self) -> RecoverRotateOwnerPlan { self.plan }
    pub fn existing_record(&self) -> Option<&PenClientRecord> { self.existing_record.as_ref() }

    pub fn sorted_active_devices(&self) -> Vec<RecoveryDeviceSummary> {
        let mut all = Vec::with_capacity(self.plan.revoked_device_summaries.len() + self.plan.kept_device_summaries.len());
        all.extend(self.plan.revoked_device_summaries.iter().cloned());
        all.extend(self.plan.kept_device_summaries.iter().cloned());
        let owner_handle = resolve_owner_sort_handle(&self.plan, &all);
        sort_recovery_devices(&mut all, owner_handle.as_deref(), self.plan.degraded_pubkey_only);
        all
    }

    pub fn flagged_devices_needing_review(&self, already_revoked: &BTreeSet<Ed25519PublicKey>) -> Vec<RecoveryDeviceSummary> {
        self.sorted_active_devices().into_iter()
            .filter(|d| !already_revoked.contains(&d.device_pubkey) && requires_flagged_revoke_prompt(d, self.plan.degraded_pubkey_only))
            .collect()
    }

    pub fn apply_revocations(&mut self, revoked_devices: BTreeSet<Ed25519PublicKey>) -> anyhow::Result<()> {
        self.plan = self.plan.with_policy(RecoveryRevocationPolicy::Surgical { revoked_devices })?;
        Ok(())
    }

    pub fn surviving_hosts_sorted(&self) -> Vec<RecoveryDeviceSummary> {
        let owner_handle = self.plan.owner_inheritable_handle.clone().or_else(|| {
            self.plan.kept_device_summaries.iter().chain(self.plan.revoked_device_summaries.iter())
                .find(|d| d.is_local_device)
                .and_then(|d| d.handle.as_deref())
                .and_then(|h| normalize_member_handle(h).ok())
        });
        let mut hosts = self.plan.surviving_hosts.clone();
        sort_recovery_devices(&mut hosts, owner_handle.as_deref(), self.plan.degraded_pubkey_only);
        hosts
    }

    pub fn partition_surviving_hosts_non_interactive(&self, stolen_mode: bool) -> NonInteractiveHostPartition {
        let (mut confirmed, mut skipped) = (BTreeSet::new(), Vec::new());
        if !stolen_mode {
            if !self.plan.is_blank_machine && !self.plan.degraded_pubkey_only {
                for h in &self.plan.surviving_hosts {
                    if h.risk_flags.is_empty() { confirmed.insert(h.device_pubkey); }
                    else { skipped.push(h.clone()); }
                }
            } else {
                skipped = self.plan.surviving_hosts.clone();
            }
        }
        NonInteractiveHostPartition { confirmed_surviving_hosts: confirmed, skipped_flagged_hosts: skipped }
    }

    pub fn validate_non_interactive_keep_gate(&self, explicit_mode: Option<&RecoveryModeSpec>) -> anyhow::Result<()> {
        let unverified = self.plan.kept_device_summaries.iter().filter(|d| !d.is_local_device).count();
        if (self.plan.is_blank_machine || self.plan.degraded_pubkey_only)
            && explicit_mode != Some(&RecoveryModeSpec::Stolen)
            && unverified > 0
        {
            if self.plan.degraded_pubkey_only {
                bail!("refusing non-interactive recovery keeping {unverified} unverified device(s) in degraded pubkey-only mode (directory metadata unavailable); run in an interactive foreground terminal to review fingerprints, or pass --stolen --yes");
            }
            bail!("refusing non-interactive recovery keeping {unverified} unverified pre-existing device(s) on a blank machine (no local baseline); run in an interactive foreground terminal to review each device, or pass --stolen --yes");
        }
        Ok(())
    }

    pub fn degraded_keep_count(&self, revoked_set: &BTreeSet<Ed25519PublicKey>) -> usize {
        if !self.plan.degraded_pubkey_only { return 0; }
        self.plan.revoked_device_summaries.iter().chain(self.plan.kept_device_summaries.iter())
            .filter(|d| !revoked_set.contains(&d.device_pubkey))
            .count()
    }

    pub fn should_seal_recovered_vault(
        &self, owner: &dyn OwnerKeyVaultStore, lock: bool, no_lock: bool, has_password_file: bool,
    ) -> bool {
        let was_sealed = self.existing_record.as_ref().is_some_and(|rec| {
            rec.owner_vault_sealed
                || owner.inspect_owner_state(rec.group_id).is_ok_and(|info| info.custody == OwnerCustodyKind::PasswordSealed)
        });
        !no_lock && (lock || has_password_file || was_sealed)
    }

    pub fn blank_enroll_preview(
        &self, explicit_handle: Option<&str>, explicit_device_name: Option<&str>, default_device_name: Option<String>,
    ) -> Option<BlankEnrollPreview> {
        if !self.plan.is_blank_machine { return None; }
        let (handle, inherited_owner_handle) = match explicit_handle {
            Some(h) => (Some(h.to_owned()), false),
            None => match self.plan.owner_inheritable_handle.as_deref() {
                Some(owner_h) => (Some(owner_h.to_owned()), true),
                None => (None, false),
            },
        };
        Some(BlankEnrollPreview {
            handle, inherited_owner_handle,
            device_name: explicit_device_name.map(str::to_owned).or(default_device_name),
        })
    }

    pub fn resolve_blank_enroll_non_interactive(
        &self, explicit_handle: Option<&str>, explicit_device_name: Option<&str>,
        default_device_name: anyhow::Result<String>, pen_slug_arg: Option<&str>, apex_override: Option<String>,
    ) -> anyhow::Result<BlankMachineEnrollConfig> {
        let handle = match explicit_handle {
            Some(raw) => Some(normalize_member_handle_for_write(raw)?),
            None if self.plan.owner_inheritable_handle.is_some() => None,
            None => bail!("cannot determine owner handle automatically (directory unavailable or owner device absent); pass --handle <HANDLE> for non-interactive blank-machine recovery"),
        };
        let device_name = match explicit_device_name {
            Some(raw) => normalize_and_validate_device_name(raw)?,
            None => default_device_name?,
        };
        Ok(BlankMachineEnrollConfig {
            handle, device_name, client_only: false,
            pen_slug_override: self.plan.degraded_pubkey_only.then(|| pen_slug_arg.map(str::to_owned)).flatten(),
            pen_apex_override: apex_override,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hogman_dag::test_support::DagFixture;
    use hogman_dag::{Ed25519SecretKey, GroupId};

    use super::*;
    use crate::ops::membership::format_device_fingerprint;
    use crate::ops::recovery::RecoveryDeviceRiskFlag;

    fn make_dev(
        handle: Option<&str>,
        device_name: Option<&str>,
        is_local_device: bool,
        is_host: bool,
        risk_flags: Vec<RecoveryDeviceRiskFlag>,
    ) -> RecoveryDeviceSummary {
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        RecoveryDeviceSummary {
            device_pubkey: pk,
            fingerprint: format_device_fingerprint(&pk),
            handle: handle.map(str::to_owned),
            device_name: device_name.map(str::to_owned),
            is_local_device,
            is_host,
            admitted_at_seq: Some(1),
            admitted_owner_epoch: Some(1),
            has_active_cert_grant: is_host,
            had_active_shares: Vec::new(),
            default_revoke: !risk_flags.is_empty(),
            risk_flags,
            kick_command: "hogman kick".to_owned(),
        }
    }

    fn make_stub_session(
        is_blank_machine: bool,
        degraded_pubkey_only: bool,
        kept_device_summaries: Vec<RecoveryDeviceSummary>,
        surviving_hosts: Vec<RecoveryDeviceSummary>,
    ) -> FreshRecoverySession {
        let dag = DagFixture::new_pen("farm");
        let plan = RecoverRotateOwnerPlan {
            group_id: GroupId([0x11; 32]),
            pen_slug: "farm".to_owned(),
            is_blank_machine,
            degraded_pubkey_only,
            has_staged_resume: false,
            owner_inheritable_handle: Some("owner".to_owned()),
            owner_inheritable_member_id: None,
            previous_owner_epoch: 1,
            new_owner_epoch: 2,
            next_seq: 2,
            next_gmk_epoch: 2,
            cancels_pending_delete: false,
            unfreezes_equivocation: false,
            revoked_devices: Vec::new(),
            revoked_device_summaries: Vec::new(),
            kept_devices: kept_device_summaries
                .iter()
                .map(|d| d.device_pubkey)
                .collect(),
            kept_device_summaries,
            surviving_hosts,
            already_revoked_devices: Vec::new(),
            revoked_grants_count: 0,
            stripped_directory_members: 0,
            stripped_directory_shares: 0,
            stripped_share_names: Vec::new(),
            stripped_relay_overrides: false,
            stripped_relay_urls: Vec::new(),
            local_device_already_revoked: false,
            local_device_survives: !is_blank_machine,
            retired_handles_count: 0,
            handles_exhausted_at_unix: None,
            clear_retired_handles: false,
            state: dag.state,
            rec: None,
            local_pre_sync_state: None,
            local_pre_sync_dir: None,
            remote_host_shares: BTreeMap::new(),
            registry_url: Url::parse("http://127.0.0.1:8080").unwrap(),
            pinned_relay_url: "https://relay.example".to_owned(),
            allowed_relay_urls: vec!["https://relay.example".to_owned()],
            pen_apex: "hogman.test".to_owned(),
            prev_dir: None,
            revoked_set: BTreeSet::new(),
            surviving_devices: BTreeMap::new(),
            offline: false,
            allow_insecure_http: true,
            staged_resume: None,
        };
        FreshRecoverySession {
            plan,
            existing_record: None,
        }
    }

    #[test]
    fn validate_recovery_pre_plan_gate_enforces_mutual_exclusion_and_non_tty_rules() {
        assert_eq!(
            validate_recovery_pre_plan_gate(&RecoveryGateInput {
                lock: true,
                no_lock: true,
                interactive: true,
                ..Default::default()
            })
            .unwrap_err()
            .to_string(),
            "--lock and --no-lock cannot be combined"
        );
        assert!(
            validate_recovery_pre_plan_gate(&RecoveryGateInput {
                password_file_is_stdin: true,
                interactive: true,
                ..Default::default()
            })
            .unwrap_err()
            .to_string()
            .contains("cannot use --password-file -")
        );
        assert_eq!(
            validate_recovery_pre_plan_gate(&RecoveryGateInput {
                stolen: true,
                revoke_none: true,
                interactive: true,
                ..Default::default()
            })
            .unwrap_err()
            .to_string(),
            "--stolen, --revoke, and --revoke-none cannot be combined"
        );
        assert!(
            validate_recovery_pre_plan_gate(&RecoveryGateInput {
                interactive: false,
                ..Default::default()
            })
            .unwrap_err()
            .to_string()
            .contains("non-interactive (or --json / piped-stdout) recovery requires an explicit mode")
        );
        assert!(
            validate_recovery_pre_plan_gate(&RecoveryGateInput {
                stolen: true,
                interactive: false,
                ..Default::default()
            })
            .unwrap_err()
            .to_string()
            .contains("non-interactive recovery requires --yes")
        );
        assert!(
            validate_recovery_pre_plan_gate(&RecoveryGateInput {
                yes: true,
                interactive: true,
                ..Default::default()
            })
            .unwrap_err()
            .to_string()
            .contains("--yes requires an explicit mode")
        );

        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        let revoke = vec![pk.to_hex()];
        let mode = validate_recovery_pre_plan_gate(&RecoveryGateInput {
            revoke: &revoke,
            yes: true,
            interactive: false,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(mode, Some(RecoveryModeSpec::Revoke(BTreeSet::from([pk]))));
    }

    #[test]
    fn sort_recovery_devices_orders_local_then_owner_then_members() {
        let member_bob = make_dev(Some("bob"), Some("laptop"), false, false, vec![]);
        let owner_other = make_dev(Some("alice"), Some("phone"), false, false, vec![]);
        let local_dev = make_dev(Some("alice"), Some("workstation"), true, true, vec![]);
        let member_carol = make_dev(Some("carol"), Some("desktop"), false, true, vec![]);

        let mut list = vec![
            member_carol.clone(),
            owner_other.clone(),
            member_bob.clone(),
            local_dev.clone(),
        ];
        sort_recovery_devices(&mut list, Some("alice"), false);
        assert_eq!(list[0].device_pubkey, local_dev.device_pubkey);
        assert_eq!(list[1].device_pubkey, owner_other.device_pubkey);
        assert_eq!(list[2].device_pubkey, member_bob.device_pubkey);
        assert_eq!(list[3].device_pubkey, member_carol.device_pubkey);
    }

    #[test]
    fn parse_known_revoke_selection_accepts_index_pubkey_fingerprint_and_rejects_unknown() {
        let d1 = make_dev(Some("alice"), Some("dev1"), true, true, vec![]);
        let d2 = make_dev(Some("bob"), Some("dev2"), false, false, vec![]);
        let d3 = make_dev(Some("carol"), Some("dev3"), false, true, vec![]);
        let devices = vec![d1.clone(), d2.clone(), d3.clone()];

        assert!(parse_known_revoke_selection("", &devices).unwrap().is_empty());
        assert!(parse_known_revoke_selection("none", &devices).unwrap().is_empty());

        let fp_stripped = d3.fingerprint.replace('-', "").to_lowercase();
        let line = format!("1, {} {}", d2.device_pubkey.to_hex(), fp_stripped);
        let parsed = parse_known_revoke_selection(&line, &devices).unwrap();
        assert_eq!(
            parsed,
            vec![d1.device_pubkey, d2.device_pubkey, d3.device_pubkey]
        );
        assert!(
            parse_known_revoke_selection("99", &devices)
                .unwrap_err()
                .to_string()
                .contains("unrecognized device selector '99'")
        );
    }

    #[test]
    fn partition_surviving_hosts_non_interactive_never_auto_confirms_flagged_or_blank_hosts() {
        let clean_host = make_dev(Some("owner"), Some("srv1"), true, true, vec![]);
        let flagged_host = make_dev(
            Some("bob"),
            Some("srv2"),
            false,
            true,
            vec![RecoveryDeviceRiskFlag::UnknownCertGrant],
        );

        let enrolled = make_stub_session(
            false,
            false,
            vec![clean_host.clone(), flagged_host.clone()],
            vec![clean_host.clone(), flagged_host.clone()],
        );
        let part = enrolled.partition_surviving_hosts_non_interactive(false);
        assert_eq!(
            part.confirmed_surviving_hosts,
            BTreeSet::from([clean_host.device_pubkey])
        );
        assert_eq!(part.skipped_flagged_hosts.len(), 1);
        assert_eq!(
            part.skipped_flagged_hosts[0].device_pubkey,
            flagged_host.device_pubkey
        );

        let stolen_part = enrolled.partition_surviving_hosts_non_interactive(true);
        assert!(stolen_part.confirmed_surviving_hosts.is_empty());
        assert!(stolen_part.skipped_flagged_hosts.is_empty());

        let blank = make_stub_session(
            true,
            false,
            vec![clean_host.clone()],
            vec![clean_host.clone()],
        );
        let blank_part = blank.partition_surviving_hosts_non_interactive(false);
        assert!(blank_part.confirmed_surviving_hosts.is_empty());
        assert_eq!(blank_part.skipped_flagged_hosts.len(), 1);
    }

    #[test]
    fn validate_non_interactive_keep_gate_blocks_blank_and_degraded_unless_stolen() {
        let remote_dev = make_dev(
            Some("bob"),
            Some("phone"),
            false,
            false,
            vec![RecoveryDeviceRiskFlag::BlankMachineNoBaseline],
        );

        let blank = make_stub_session(true, false, vec![remote_dev.clone()], vec![]);
        assert!(
            blank
                .validate_non_interactive_keep_gate(Some(&RecoveryModeSpec::RevokeNone))
                .unwrap_err()
                .to_string()
                .contains("on a blank machine (no local baseline)")
        );
        assert!(
            blank
                .validate_non_interactive_keep_gate(Some(&RecoveryModeSpec::Stolen))
                .is_ok()
        );

        let degraded = make_stub_session(false, true, vec![remote_dev], vec![]);
        assert!(
            degraded
                .validate_non_interactive_keep_gate(Some(&RecoveryModeSpec::RevokeNone))
                .unwrap_err()
                .to_string()
                .contains("in degraded pubkey-only mode (directory metadata unavailable)")
        );
        assert!(
            degraded
                .validate_non_interactive_keep_gate(Some(&RecoveryModeSpec::Stolen))
                .is_ok()
        );
    }
}
