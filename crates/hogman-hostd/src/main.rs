#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "hogman-hostd",
    version = hogman_hostd::CRATE_VERSION,
    about = "Hogman V2 host daemon for sharing local web apps, folders, and game servers"
)]
struct Cli {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hogman_net::ensure_crypto_provider();
    let _cli = Cli::parse();
    Ok(())
}
