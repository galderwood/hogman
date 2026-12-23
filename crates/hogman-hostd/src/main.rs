//! `hogman-hostd` CLI binary entrypoint.

#![forbid(unsafe_code)]

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hogman_hostd::run_cli().await
}
