//! CLI handler for `hogman update [--check-only] [--version <tag>] [--releases-base-url <url>]`.

use anyhow::Context;
use url::Url;

use crate::update::{
    PromotionKeyring, ReleaseKeyring, apply_update_with_proxy, check_for_update_with_proxy,
};

use super::CliContext;

pub(super) async fn run_update(
    ctx: &CliContext,
    check_only: bool,
    version: Option<String>,
    releases_base_url: Option<Url>,
) -> anyhow::Result<()> {
    let keyring = ReleaseKeyring::production()?;
    let promotion_keyring = PromotionKeyring::production()?;
    let proxy = ctx.config.validated_proxy_url()?;
    let outcome = if check_only {
        check_for_update_with_proxy(
            &ctx.state_dir,
            releases_base_url.as_ref(),
            version.as_deref(),
            crate::CRATE_VERSION,
            proxy.as_ref(),
            &keyring,
            &promotion_keyring,
        )
        .await?
    } else {
        let current_exe = std::env::current_exe()
            .context("cannot determine current hogman executable path for self-update")?;
        apply_update_with_proxy(
            &ctx.state_dir,
            &current_exe,
            releases_base_url.as_ref(),
            version.as_deref(),
            crate::CRATE_VERSION,
            proxy.as_ref(),
            &keyring,
            &promotion_keyring,
        )
        .await?
    };

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else if outcome.check_only {
        if outcome.up_to_date {
            println!(
                "hogman {} is up to date (verified release serial {}).",
                outcome.current_version, outcome.release_serial
            );
        } else {
            println!(
                "Update available: {} -> {} (serial={}, asset={}, sha256={}).",
                outcome.current_version,
                outcome.available_version,
                outcome.release_serial,
                outcome.asset_name,
                outcome.sha256
            );
            println!("Run `hogman update` to verify and install.");
        }
    } else if outcome.up_to_date {
        println!(
            "hogman {} is already up to date (verified release serial {}).",
            outcome.current_version, outcome.release_serial
        );
    } else if !outcome.updated && outcome.hostd_updated {
        let hostd_target = outcome
            .hostd_target_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "hogman-hostd".to_owned());
        println!(
            "hogman {} is already up to date; repaired sibling hogman-hostd at {} to {} (serial={}, Ed25519 + ML-DSA-87 + SHA-256 verified).",
            outcome.current_version,
            hostd_target,
            outcome.available_version,
            outcome.release_serial
        );
    } else {
        let target = outcome
            .target_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "hogman".to_owned());
        println!(
            "Updated hogman {} -> {} at {} (serial={}, Ed25519 + ML-DSA-87 + SHA-256 verified).",
            outcome.current_version, outcome.available_version, target, outcome.release_serial
        );
        if outcome.hostd_updated {
            let hostd_target = outcome
                .hostd_target_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "hogman-hostd".to_owned());
            println!("Updated sibling hogman-hostd at {hostd_target} (SHA-256 verified).");
        }
    }
    Ok(())
}
