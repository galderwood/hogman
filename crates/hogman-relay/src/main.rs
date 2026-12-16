#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "hogman-relay",
    version = hogman_relay::CRATE_VERSION,
    about = "Hogman V2 per-GroupID encrypted relay and QUIC Address Discovery (QAD) server"
)]
struct Cli {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _cli = Cli::parse();
    Ok(())
}
