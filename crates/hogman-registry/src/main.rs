#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "hogman-registry",
    version = hogman_registry::CRATE_VERSION,
    about = "Hogman V2 payload-blind authority log and encrypted wrap registry"
)]
struct Cli {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _cli = Cli::parse();
    Ok(())
}
