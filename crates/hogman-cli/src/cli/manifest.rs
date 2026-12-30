//! CLI handlers for `hogman apply` and `hogman export`.

#![forbid(unsafe_code)]

use anyhow::bail;
use serde::Serialize;

use crate::manifest::{
    ApplyOptions, ExportOptions, StdApplyPromptIo, apply_manifest_with_io, export_manifest,
};
use crate::state::open_hot_keychain;

use super::CliContext;
use super::args::{ApplyArgs, ExportArgs};

#[derive(Debug, Serialize)]
struct ApplyJsonPen {
    pen: String,
    status: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    published_seq: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    registry_ahead: bool,
}

#[derive(Debug, Serialize)]
struct ApplyJsonOutput {
    manifest: String,
    dry_run: bool,
    prune: bool,
    declined: bool,
    ok: bool,
    pens: Vec<ApplyJsonPen>,
}

#[derive(Debug, Serialize)]
struct ExportJsonOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    out_file: Option<String>,
    pens: Vec<String>,
    toml: String,
    warnings: Vec<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

pub(super) async fn run_apply(ctx: &CliContext, args: ApplyArgs) -> anyhow::Result<()> {
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let pre_ct_eligible: std::collections::HashSet<hogman_dag::GroupId> = if !args.dry_run
        && !ctx.json
        && let Ok(store) = crate::state::ClientStore::open_readonly(ctx.state_dir.clone())
    {
        store
            .list_pens()
            .into_iter()
            .filter(|rec| {
                super::share::should_emit_ct_log_notice_before_write(
                    &store,
                    &ctx.state_dir,
                    &rec.group_id,
                )
            })
            .map(|rec| rec.group_id)
            .collect()
    } else {
        std::collections::HashSet::new()
    };

    let mut prompt_io = StdApplyPromptIo;
    let opts = ApplyOptions {
        file: args.file,
        pen: args.pen,
        dry_run: args.dry_run,
        prune: args.prune,
        yes: args.yes,
        allow_unsafe: args.allow_unsafe,
        offline: args.offline,
        allow_insecure_http: ctx.allow_insecure_http,
        #[cfg(test)]
        fail_phase3_after_publish_for_test: None,
    };

    let report = apply_manifest_with_io(&ctx.state_dir, &keychain, &opts, &mut prompt_io).await?;

    if !ctx.json && !report.dry_run && !report.declined && !pre_ct_eligible.is_empty()
        && let Ok(mut store) = crate::state::ClientStore::open(ctx.state_dir.clone())
    {
        for outcome in &report.outcomes {
            if outcome.status != crate::manifest::ApplyPenStatus::Applied {
                continue;
            }
            let Some(rec) = store.find_by_slug(&outcome.pen_slug).cloned() else {
                continue;
            };
            if !pre_ct_eligible.contains(&rec.group_id) {
                continue;
            }
            let shares_path =
                crate::ops::default_shares_file_path(&ctx.state_dir, &rec.group_id);
            if let Ok(Some(file)) = crate::ops::load_local_shares_file_optional(&shares_path)
                && let Some(first_https) = file.shares.iter().find(|s| {
                    matches!(
                        s.kind,
                        crate::ops::LocalShareKind::Web | crate::ops::LocalShareKind::Folder
                    )
                })
            {
                let fqdn = first_https.fqdn.clone().unwrap_or_else(|| {
                    format!("{}--{}.{}", first_https.slug, rec.pen_slug, rec.pen_apex)
                });
                super::share::emit_ct_log_notice_once(&mut store, &rec.group_id, &fqdn, ctx.json);
            }
        }
    }

    if ctx.json {
        let json_out = ApplyJsonOutput {
            manifest: report.plan.manifest_display_path.display().to_string(),
            dry_run: report.dry_run,
            prune: report.plan.prune,
            declined: report.declined,
            ok: !report.has_failure(),
            pens: report
                .outcomes
                .iter()
                .map(|o| ApplyJsonPen {
                    pen: o.pen_slug.clone(),
                    status: o.status.as_str().to_owned(),
                    message: o.message.clone(),
                    published_seq: o.published_seq,
                    registry_ahead: o.registry_ahead,
                })
                .collect(),
        };
        println!("{}", serde_json::to_string_pretty(&json_out)?);
    } else if report.dry_run {
        print!("{}", report.plan_text);
        println!("\nDry run complete; no changes written.");
    } else if report.declined {
        eprintln!("Aborted; no changes applied.");
    } else {
        if !report.plan.has_any_change() {
            println!("No changes.");
        } else {
            print!("{}", report.format_status_table());
        }
    }

    if report.has_failure() {
        let failed: Vec<String> = report
            .outcomes
            .iter()
            .filter(|o| o.status == crate::manifest::ApplyPenStatus::Failed)
            .map(|o| format!("{}: {}", o.pen_slug, o.message))
            .collect();
        bail!("apply failed for {}", failed.join("; "));
    }
    Ok(())
}

pub(super) fn run_export(ctx: &CliContext, args: ExportArgs) -> anyhow::Result<()> {
    let opts = ExportOptions {
        pen: args.pen,
        out_file: args.out,
    };
    let report = export_manifest(&ctx.state_dir, &opts)?;

    for warning in &report.warnings {
        eprintln!("{warning}");
    }

    if ctx.json {
        let json_out = ExportJsonOutput {
            out_file: report.out_file.as_ref().map(|p| p.display().to_string()),
            pens: report.manifest.pens.keys().cloned().collect(),
            toml: report.toml,
            warnings: report.warnings,
        };
        println!("{}", serde_json::to_string_pretty(&json_out)?);
    } else if let Some(ref out_path) = report.out_file {
        eprintln!("Exported hogman.toml to {}", out_path.display());
    } else {
        print!("{}", report.toml);
    }
    Ok(())
}
