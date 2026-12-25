//! CLI command handler for `hogman browser-setup`.

use std::path::PathBuf;

use anyhow::Context;

use crate::browser_setup::{
    BrowserSetupEnv, BrowserSetupInstallRequest, inspect_browser_setup, install_browser_setup,
    uninstall_browser_setup,
};
use crate::native_host::AllowedOrigins;
use crate::service::SystemCommandRunner;

use super::CliContext;

pub(super) struct BrowserSetupCommandArgs {
    pub status: bool,
    pub uninstall: bool,
    pub all: bool,
    pub binary: Option<PathBuf>,
    #[cfg(any(test, debug_assertions))]
    pub chrome_ids: Vec<String>,
    #[cfg(any(test, debug_assertions))]
    pub firefox_ids: Vec<String>,
}

pub(super) fn run_browser_setup(
    ctx: &CliContext,
    args: BrowserSetupCommandArgs,
) -> anyhow::Result<()> {
    let env = BrowserSetupEnv::from_system(ctx.state_dir.clone());
    let runner = SystemCommandRunner::new();

    if args.status {
        let status = inspect_browser_setup(&env, &runner)?;
        if ctx.json {
            println!("{}", serde_json::to_string_pretty(&status)?);
        } else {
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "Native Messaging launcher: {} ({})",
                status.launcher_path, status.launcher_detail
            );
            println!();
            for b in &status.browsers {
                let badge = if b.registered && b.valid {
                    format!("{}          ", super::style::ok("[OK]", use_color))
                } else if b.registered {
                    format!("{}        ", super::style::warn("[WARN]", use_color))
                } else if b.detected {
                    format!("{}     ", super::style::warn("[MISSING]", use_color))
                } else {
                    super::style::dim("[NOT DETECTED]", use_color)
                };
                println!("  {badge} {}: {}", b.display_name, b.detail);
                println!(
                    "                 {}",
                    super::style::dim(&b.manifest_path, use_color)
                );
            }
        }
        return Ok(());
    }

    if args.uninstall {
        let outcome = uninstall_browser_setup(&env, &runner)?;
        if ctx.json {
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        } else {
            if outcome.removed_manifests.is_empty() && !outcome.launcher_removed {
                println!("No Hogman browser Native Messaging registrations found.");
            } else {
                for m in &outcome.removed_manifests {
                    println!("Removed manifest: {m}");
                }
                for k in &outcome.removed_registry_keys {
                    println!("Removed registry key: {k}");
                }
                if outcome.launcher_removed {
                    println!("Removed launcher: {}", outcome.launcher_path);
                }
            }
        }
        return Ok(());
    }

    let binary_path = match args.binary {
        Some(path) => path,
        None => {
            std::env::current_exe().context("cannot determine current hogman executable path")?
        }
    };

    #[cfg(any(test, debug_assertions))]
    let allowed_origins = AllowedOrigins::with_dev_overrides(&args.chrome_ids, &args.firefox_ids)?;
    #[cfg(not(any(test, debug_assertions)))]
    let allowed_origins = AllowedOrigins::official();

    let outcome = install_browser_setup(
        &env,
        &runner,
        &BrowserSetupInstallRequest {
            binary_path,
            register_all: args.all,
            allowed_origins,
        },
    )?;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "Installed Native Messaging launcher: {}",
            outcome.launcher_path
        );
        if outcome.registered.is_empty() {
            println!(
                "No supported browser profiles were detected. Open your browser once or run `hogman browser-setup --all`."
            );
        } else {
            for entry in &outcome.registered {
                if let Some(ref reg_key) = entry.registry_key {
                    println!(
                        "  Registered {}: {} ({reg_key})",
                        entry.display_name, entry.manifest_path
                    );
                } else {
                    println!(
                        "  Registered {}: {}",
                        entry.display_name, entry.manifest_path
                    );
                }
            }
        }
    }
    Ok(())
}
