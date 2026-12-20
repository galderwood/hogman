#![forbid(unsafe_code)]

use clap::Parser;
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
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
