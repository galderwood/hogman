//! Hogman V2 desktop host-publishing operations (Layer 2):
//! - Local `shares.json` / `streams.json` validation, publishing, removal, and GMK-rotation
//!   auto-republish (`host_shares`, `share_target_validation`)
//! - Desktop wrappers for `sync_pen_once`, `execute_recover_rotate_owner*`, `resume_staged_recovery`,
//!   `recover_rotate_owner`, `wipe_pen_local_state`, `execute_leave_pen`, `publish_share_for_pen`,
//!   and `remove_share_for_pen` that compose mobile-clean `hogman-client-ops` with desktop
//!   host-share republishing and per-user daemon service uninstallation.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! [`hogman_client_core::dev_guard::IS_DEV_CLIENT`] without defining a local `dev-client`
//! feature (`RT-12a`).

#![forbid(unsafe_code)]

mod host_shares;
mod share_target_validation;

#[cfg(test)]
mod tests;

use std::path::Path;

use anyhow::bail;
use hogman_dag::{GroupId, RecoveryPhrase};
use url::Url;

use hogman_client_core::config::load_configured_proxy;
use hogman_client_core::state::{
    ClientStore, HotKeychainStore, PenClientRecord, open_hot_keychain,
};
use hogman_client_ops::ops::{
    LeavePenOutcome, LocalPenWipeReport, PenTarget, RecoverRotateOwnerOutcome,
    RecoverRotateOwnerPlan, RecoveryExecuteOptions, RecoveryPostRepublishContext,
    RecoveryRevocationPolicy, SyncPenOutcome, clear_staged_recovery,
    execute_recover_rotate_owner_with_options_core, plan_recover_rotate_owner, resolve_pen,
    resume_staged_recovery_core, sync_pen_once_with_state,
};
use hogman_desktop_platform::service::maybe_uninstall_daemon_service_after_wipe;
use hogman_owner_keys::OwnerKeyVaultStore;

pub(crate) use hogman_client_core::{CliError, Result, config, registry_client};

pub(crate) mod state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

pub use hogman_hostd::config::{
    LOCAL_STREAMS_FILE_VERSION, LocalAllowedPeers, LocalStreamSpec, LocalStreamsFile,
    MAX_LOCAL_STREAMS_FILE_BYTES, MAX_PERSISTENT_STREAMS_PER_PEN, MAX_STREAM_ALLOWED_PEERS,
    default_streams_file_path,
};

pub use host_shares::{
    AutoRepublishHostSharesOutcome, AutoRepublishHostSharesPlan, HostSharesCasToken,
    PreparedAutoRepublishHostShares, PreparedHostSharesOutcome, PreparedHostSharesTx,
    PublishHostShareOutcome, PublishHostShareRequest, PublishHostStreamOutcome,
    PublishHostStreamRequest, PublishShareTarget, RemoveHostShareOutcome, RemoveHostStreamOutcome,
    apply_host_shares_tx_pins, auto_republish_local_host_shares_for_sync,
    build_merged_host_share_entries, commit_auto_republish_local_host_shares,
    commit_host_shares_tx_record, compute_host_share_entries_hash, default_shares_file_path,
    emit_ct_log_notice_once, format_ct_log_visibility_notice, infer_publish_target,
    infer_publish_target_with_base_dir, load_verified_host_context_hot_only,
    next_host_shares_seq_for_record, prepare_auto_republish_local_host_shares,
    prepare_host_shares_tx, publish_host_share, publish_host_stream_service,
    publish_host_stream_service_with_validator, remove_host_share, remove_host_stream_service,
    restore_host_streams_file, should_emit_ct_log_notice_before_write,
    validate_and_advance_host_shares_record,
};

pub use share_target_validation::{
    GAME_PORT_DENYLIST, GAME_PORT_MIN, LOCAL_SHARES_FILE_VERSION, LocalShareKind, LocalShareSpec,
    LocalSharesFile, TargetValidationPolicy, is_denied_game_port, load_local_shares_file_optional,
    save_local_shares_file, validate_folder_target, validate_game_port, validate_game_target,
    validate_web_target,
};

/// Outcome of publishing a local share via [`publish_share_for_pen`].
#[derive(Debug, Clone)]
pub struct PublishShareForPenOutcome {
    pub outcome: PublishHostShareOutcome,
    pub ct_log_notice: Option<String>,
}

/// Publishes a local host share (`slug`, `raw_target`) on `pen_slug`, enforcing local-host status
/// and returning any one-time CT log visibility notice.
pub async fn publish_share_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    slug: String,
    raw_target: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<PublishShareForPenOutcome> {
    let target = infer_publish_target(raw_target)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let is_local_host = store
        .load_pen_authority_log(&rec.group_id)
        .ok()
        .flatten()
        .is_some_and(|st| st.is_host_active(&rec.device_pubkey));
    if !is_local_host {
        bail!(
            "This device is not an active host server for '{}' — publish shares from a host device.",
            rec.pen_slug
        );
    }

    let emit_ct_notice = matches!(
        target,
        PublishShareTarget::Web { .. } | PublishShareTarget::Folder { .. }
    ) && should_emit_ct_log_notice_before_write(&store, state_dir, &rec.group_id);

    let out = publish_host_share(
        &mut store,
        &hot,
        PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: pen_slug.to_owned(),
            },
            slug,
            target,
            direct_only: false,
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http,
        },
    )
    .await?;

    let ct_log_notice = if emit_ct_notice && out.kind.requires_cert_grant() {
        let _ = store.mutate_pen_atomic(&out.group_id, |r| {
            r.ct_log_notice_shown = true;
            Ok(())
        });
        Some(format_ct_log_visibility_notice(&out.fqdn))
    } else {
        None
    };
    Ok(PublishShareForPenOutcome {
        outcome: out,
        ct_log_notice,
    })
}

/// Removes a locally hosted share `slug` on `pen_slug`.
pub async fn remove_share_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    slug: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<RemoveHostShareOutcome> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    remove_host_share(
        &mut store,
        &hot,
        &PenTarget {
            pen_slug: pen_slug.to_owned(),
        },
        slug,
        None,
        false,
        allow_insecure_http,
    )
    .await
}

/// Returns `true` iff a completed pen sync outcome is eligible for immediate desktop
/// `shares.json`/`streams.json` auto-republish.
pub(crate) fn should_auto_republish_host_shares_after_sync(outcome: &SyncPenOutcome) -> bool {
    !outcome.revoked
        && !outcome.frozen
        && !outcome.pending_delete
        && !outcome.registry_access_denied
        && outcome.gmk_unwrap_ok
}

/// Desktop wrapper around [`hogman_client_ops::ops::sync_pen_once_with_state`] that also performs
/// synchronous immediate auto-republish of local `shares.json`/`streams.json` when this active
/// host's current `GMK` epoch has unpublished local host shares (`#6481`, `#6485`).
pub async fn sync_pen_once(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    save_registry: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SyncPenOutcome> {
    let (outcome, state_opt, target_registry, proxy_url) = sync_pen_once_with_state(
        store,
        hot,
        owner,
        pen_or_group_id,
        registry_override,
        save_registry,
        allow_insecure_http,
    )
    .await?;
    if let Some(state) = state_opt
        && should_auto_republish_host_shares_after_sync(&outcome)
    {
        // Synchronous immediate republish (zero jitter) when this active host holds
        // unpublished local `shares.json`/`streams.json` for `state.gmk_epoch()` (`#6481`, `#6485`).
        // Uses strictly `&dyn HotKeychainStore` (ZERO `sk_owner` access) and sanitized logs.
        match auto_republish_local_host_shares_for_sync(
            store,
            hot,
            &state,
            &target_registry,
            proxy_url.as_ref(),
            allow_insecure_http,
        )
        .await
        {
            Ok(AutoRepublishHostSharesOutcome::Republished {
                gmk_epoch,
                entry_count,
                ..
            }) => {
                tracing::info!(
                    group_id = %outcome.group_id.to_hex(),
                    pen_slug = %outcome.pen_slug,
                    gmk_epoch,
                    entry_count,
                    "republished local host shares for current GMK epoch during sync"
                );
            }
            Ok(_) => {}
            Err(_) => {
                tracing::warn!(
                    group_id = %outcome.group_id.to_hex(),
                    pen_slug = %outcome.pen_slug,
                    gmk_epoch = state.gmk_epoch(),
                    "deferred automatic host-shares republish during sync"
                );
            }
        }
    }
    Ok(outcome)
}

async fn finalize_recovery_with_host_republish(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    mut outcome: RecoverRotateOwnerOutcome,
    ctx: RecoveryPostRepublishContext,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    if ctx.should_republish_local_host_shares {
        let proxy = load_configured_proxy(store.root_dir(), ctx.allow_insecure_http)
            .ok()
            .flatten();
        match Box::pin(auto_republish_local_host_shares_for_sync(
            store,
            hot,
            &ctx.state,
            &ctx.registry_url,
            proxy.as_ref(),
            ctx.allow_insecure_http,
        ))
        .await
        {
            Ok(AutoRepublishHostSharesOutcome::Republished { .. }) => {
                outcome.local_host_shares_republished = true;
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    group_id = %ctx.group_id.to_hex(),
                    %err,
                    "immediate post-recovery local host share republish failed; daemon sync will retry"
                );
            }
        }
    }
    clear_staged_recovery(store.root_dir(), &ctx.group_id)?;
    Ok(outcome)
}

/// Desktop wrapper around [`hogman_client_ops::ops::execute_recover_rotate_owner_with_options_core`]
/// preserving crash-recovery ordering (republishes local host shares BEFORE clearing staged
/// recovery state and sets `outcome.local_host_shares_republished`).
pub async fn execute_recover_rotate_owner_with_options(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    opts: RecoveryExecuteOptions,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let (outcome, ctx) = Box::pin(execute_recover_rotate_owner_with_options_core(
        store, hot, owner, phrase, plan, opts,
    ))
    .await?;
    Box::pin(finalize_recovery_with_host_republish(
        store, hot, outcome, ctx,
    ))
    .await
}

/// Desktop wrapper around [`execute_recover_rotate_owner_with_options`] using default options.
pub async fn execute_recover_rotate_owner(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    Box::pin(execute_recover_rotate_owner_with_options(
        store,
        hot,
        owner,
        phrase,
        plan,
        RecoveryExecuteOptions::default(),
    ))
    .await
}

/// Desktop wrapper around [`hogman_client_ops::ops::resume_staged_recovery_core`] that republishes
/// local host shares before clearing staged recovery state.
pub async fn resume_staged_recovery(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    phrase: &RecoveryPhrase,
    group_id: GroupId,
    seal_password: Option<&str>,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let (outcome, ctx) = Box::pin(resume_staged_recovery_core(
        store,
        hot,
        owner,
        phrase,
        group_id,
        seal_password,
        allow_insecure_http,
    ))
    .await?;
    Box::pin(finalize_recovery_with_host_republish(
        store, hot, outcome, ctx,
    ))
    .await
}

/// Desktop wrapper planning and executing forward-only `RotateOwner` recovery with immediate
/// local host-share republishing.
#[allow(clippy::too_many_arguments)]
pub async fn recover_rotate_owner(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_slug: &str,
    phrase: &RecoveryPhrase,
    policy: RecoveryRevocationPolicy,
    authority_log_override: Option<&Path>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    Box::pin(async move {
        let plan = Box::pin(plan_recover_rotate_owner(
            store,
            pen_slug,
            phrase,
            policy,
            authority_log_override,
            offline,
            allow_insecure_http,
        ))
        .await?;
        Box::pin(execute_recover_rotate_owner(store, hot, owner, phrase, plan)).await
    })
    .await
}

/// Desktop wrapper around [`hogman_client_ops::ops::wipe_pen_local_state`] that uninstalls the
/// per-user daemon service (best-effort) when the final pen is wiped in the default state dir.
pub fn wipe_pen_local_state(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    rec: &PenClientRecord,
    using_default_state_dir: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<LocalPenWipeReport> {
    let state_dir = store.root_dir().to_path_buf();
    let had_pen = store.get_pen(&rec.group_id).is_some();
    match hogman_client_ops::ops::wipe_pen_local_state_core(
        store,
        hot,
        owner,
        rec,
        using_default_state_dir,
        allow_insecure_http,
    ) {
        Ok(mut report) => {
            report.daemon_service_uninstalled = maybe_uninstall_daemon_service_after_wipe(
                &state_dir,
                report.remaining_pens,
                using_default_state_dir,
            );
            Ok(report)
        }
        Err(err) => {
            if had_pen && store.get_pen(&rec.group_id).is_none() && store.list_pens().is_empty() {
                let _ = maybe_uninstall_daemon_service_after_wipe(
                    &state_dir,
                    0,
                    using_default_state_dir,
                );
            }
            Err(err)
        }
    }
}

/// Desktop wrapper around [`hogman_client_ops::ops::execute_leave_pen`] that uninstalls the
/// per-user daemon service (best-effort) when the final pen is left in the default state dir.
pub async fn execute_leave_pen(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen_arg: &str,
    offline: bool,
    using_default_state_dir: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<LeavePenOutcome> {
    let state_dir = store.root_dir().to_path_buf();
    let target_gid = resolve_pen(store, pen_arg).ok().map(|r| r.group_id);
    match hogman_client_ops::ops::execute_leave_pen_core(
        store,
        hot,
        owner,
        pen_arg,
        offline,
        using_default_state_dir,
        allow_insecure_http,
    )
    .await
    {
        Ok(mut outcome) => {
            outcome.wipe.daemon_service_uninstalled = maybe_uninstall_daemon_service_after_wipe(
                &state_dir,
                outcome.wipe.remaining_pens,
                using_default_state_dir,
            );
            Ok(outcome)
        }
        Err(err) => {
            if let Some(gid) = target_gid
                && store.get_pen(&gid).is_none()
                && store.list_pens().is_empty()
            {
                let _ = maybe_uninstall_daemon_service_after_wipe(
                    &state_dir,
                    0,
                    using_default_state_dir,
                );
            }
            Err(err)
        }
    }
}
