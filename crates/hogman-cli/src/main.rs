#![forbid(unsafe_code)]

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hogman_net::ensure_crypto_provider();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();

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
    if let Err(err) = hogman_cli::cli::run_cli(cli).await {
        eprintln!(
            "Error: {}",
            hogman_cli::registry_client::redact_invite_tokens(&format!("{err:#}"))
        );
        std::process::exit(1);
    }
    Ok(())
}
