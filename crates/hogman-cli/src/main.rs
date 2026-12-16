#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "hogman",
    version = hogman_cli::CRATE_VERSION,
    about = "Hogman V2 private HTTPS and direct-only game sharing client"
)]
struct Cli {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hogman_net::ensure_crypto_provider();
    let _cli = Cli::parse();
    Ok(())
}
