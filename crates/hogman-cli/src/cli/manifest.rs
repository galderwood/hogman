//! CLI handler for `hogman apply`.

#![forbid(unsafe_code)]

use anyhow::bail;

use crate::manifest::{ApplyOptions, StdApplyPromptIo, apply_manifest_with_io};
use crate::state::open_hot_keychain;

use super::CliContext;
use super::args::ApplyArgs;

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
        yes: args.yes,
        allow_unsafe: args.allow_unsafe,
        offline: args.offline,
        json: ctx.json,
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
        let json_out = report.to_json_output();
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
            if !report.plan_printed {
                print!("{}", report.plan_text);
            }
            print!("{}", report.format_status_table());
        }
    }

    if report.has_failure() {
        let mut failed: Vec<String> = report
            .service_outcomes
            .iter()
            .filter(|o| o.status == crate::manifest::ApplyServiceStatus::Failed)
            .map(|o| format!("service {}: {}", o.name, o.message))
            .collect();
        failed.extend(
            report
                .outcomes
                .iter()
                .filter(|o| o.status == crate::manifest::ApplyPenStatus::Failed)
                .map(|o| format!("{}: {}", o.pen_slug, o.message)),
        );
        bail!("apply failed for {}", failed.join("; "));
    }
    Ok(())
}
