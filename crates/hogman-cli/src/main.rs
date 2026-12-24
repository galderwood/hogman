#![forbid(unsafe_code)]

use std::ffi::OsString;

use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Returns `true` when this invocation must take the sealed `hogman hostd` fast path
/// at the very top of `main()`, before any workstation tracing/TUI/config/keychain/store/updater
/// code is initialized (`S1`, `S2`, `S3`).
///
/// No environment variable or config file may switch a sealed `hogman hostd` invocation into
/// workstation mode.
fn should_dispatch_sealed_hostd(raw_args: &[OsString]) -> bool {
    let Some(argv0) = raw_args.first() else {
        return false;
    };
    if hogman_cli::native_host::is_native_host_argv0(argv0) {
        return false;
    }
    if raw_args.get(1).is_none_or(|arg| arg != "hostd") {
        return false;
    }
    raw_args.get(2).is_none_or(|arg| arg != "init-config")
}

fn main() -> anyhow::Result<()> {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if should_dispatch_sealed_hostd(&raw_args) {
        let mut hostd_args: Vec<OsString> = Vec::with_capacity(raw_args.len());
        hostd_args.push(OsString::from("hogman hostd"));
        hostd_args.extend(raw_args.into_iter().skip(2));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(8 * 1024 * 1024)
            .build()?;
        if let Err(err) = rt.block_on(Box::pin(hogman_hostd::run_cli_from(hostd_args))) {
            eprintln!("Error: {err:#}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()?;
    rt.block_on(Box::pin(async_main()))
}

async fn async_main() -> anyhow::Result<()> {
    hogman_net::ensure_crypto_provider();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(hogman_cli::tui::tracing_sink::TuiAwareMakeWriter)
        .try_init();

    // Multi-call Native Messaging dispatch: when invoked as `hogman-native-host`
    // (or `hogman-native-host.exe`) by Chrome/Brave/Edge/Arc/Vivaldi/Firefox/LibreWolf,
    // bypass `clap` and pass raw browser caller origin arguments (`argv[1..]`) directly
    // to the fail-closed origin verifier and stdio loop.
    let mut raw_args = std::env::args_os();
    if let Some(argv0) = raw_args.next()
        && hogman_cli::native_host::is_native_host_argv0(&argv0)
    {
        let rest: Vec<std::ffi::OsString> = raw_args.collect();
        if let Err(err) = Box::pin(hogman_cli::cli::run_native_host_multicall(&rest)).await {
            eprintln!(
                "Error: {}",
                hogman_cli::registry_client::redact_invite_tokens(&format!("{err:#}"))
            );
            std::process::exit(1);
        }
        return Ok(());
    }

    let cli = match hogman_cli::cli::Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let code = err.exit_code();
            let rendered = hogman_cli::registry_client::redact_invite_tokens(&err.to_string());
            if code == 0 {
                print!("{rendered}");
            } else {
                eprint!("{rendered}");
            }
            std::process::exit(code);
        }
    };
    if let Err(err) = Box::pin(hogman_cli::cli::run_cli(cli)).await {
        eprintln!(
            "Error: {}",
            hogman_cli::registry_client::redact_invite_tokens(&format!("{err:#}"))
        );
        std::process::exit(1);
    }
    Ok(())
}
