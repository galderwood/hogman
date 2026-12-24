//! Hogman V2 desktop client library: hardened blind `CONNECT` PQ SNI-pinning proxy,
//! read-only Native Messaging host, static 1-line PAC generator, client state/keychain/
//! quarantine store, direct-only game tunnel client, and `hogman doctor` diagnostics.

#![forbid(unsafe_code)]

pub mod blind_proxy;
pub mod browser_setup;
pub mod cli;
pub mod config;
pub mod daemon;
pub mod doctor;
pub mod game_client;
pub mod native_host;
pub mod net_bind;
pub mod ops;
pub mod pac;
pub mod peer_uid;
pub mod registry_client;
pub mod service;
pub mod state;
pub mod tui;
pub mod update;

#[cfg(test)]
#[path = "../tests/common/mock_registry.rs"]
pub(crate) mod mock_registry;

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;
use thiserror::Error;
use tracing_subscriber::EnvFilter;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level error type for `hogman-cli`.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("transport error: {0}")]
    Net(#[from] hogman_net::NetError),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CliError>;

/// Returns `true` when this invocation must take the sealed `hogman hostd` fast path
/// at the very top of `main()`, before any workstation tracing/TUI/config/keychain/store/updater
/// code is initialized (`S1`, `S2`, `S3`).
///
/// No environment variable or config file may switch a sealed `hogman hostd` invocation into
/// workstation mode.
pub fn should_dispatch_sealed_hostd(raw_args: &[OsString]) -> bool {
    let Some(argv0) = raw_args.first() else {
        return false;
    };
    if native_host::is_native_host_argv0(argv0) {
        return false;
    }
    if raw_args.get(1).is_none_or(|arg| arg != "hostd") {
        return false;
    }
    raw_args.get(2).is_none_or(|arg| arg != "init-config")
}

/// Shared binary entrypoint for the unified `hogman` executable.
///
/// Enforces the `S1` top-of-`main()` sealed `hogman hostd` fast-path dispatch directly into
/// `hogman_hostd::run_cli_from` before any client tracing, TUI, store, keychain, or updater code
/// is initialized, and falls back to the multi-call Native Messaging host and standard client CLI
/// for all other invocations.
pub fn run_entrypoint() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if should_dispatch_sealed_hostd(&raw_args) {
        let mut hostd_args: Vec<OsString> = Vec::with_capacity(raw_args.len());
        hostd_args.push(OsString::from("hogman hostd"));
        hostd_args.extend(raw_args.into_iter().skip(2));

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(8 * 1024 * 1024)
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("Error: {err:#}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = rt.block_on(Box::pin(hogman_hostd::run_cli_from(hostd_args))) {
            eprintln!("Error: {err:#}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Error: {err:#}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(Box::pin(async_entrypoint(raw_args)))
}

fn print_cli_error(err: &anyhow::Error) {
    let use_color = cli::stderr_color(false);
    let wrap_width = std::io::stderr().is_terminal().then_some(cli::WRAP_WIDTH);
    eprintln!("{}", cli::format_cli_error(err, use_color, wrap_width));
}

async fn async_entrypoint(raw_args: Vec<OsString>) -> ExitCode {
    hogman_net::ensure_crypto_provider();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(tui::tracing_sink::TuiAwareMakeWriter)
        .try_init();

    // Multi-call Native Messaging dispatch: when invoked as `hogman-native-host`
    // (or `hogman-native-host.exe`) by Chrome/Brave/Edge/Arc/Vivaldi/Firefox/LibreWolf,
    // bypass `clap` and pass raw browser caller origin arguments (`argv[1..]`) directly
    // to the fail-closed origin verifier and stdio loop.
    if let Some((argv0, rest)) = raw_args.split_first()
        && native_host::is_native_host_argv0(argv0)
    {
        if let Err(err) = Box::pin(cli::run_native_host_multicall(rest)).await {
            print_cli_error(&err);
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let parsed = match cli::Cli::try_parse_from(&raw_args) {
        Ok(c) => c,
        Err(err) => {
            let code = err.exit_code();
            let rendered = registry_client::redact_invite_tokens(&err.to_string());
            if code == 0 {
                print!("{rendered}");
            } else {
                eprint!("{rendered}");
            }
            return ExitCode::from(u8::try_from(code).unwrap_or(1));
        }
    };
    if let Err(err) = Box::pin(cli::run_cli(parsed)).await {
        print_cli_error(&err);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod entrypoint_tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn should_dispatch_sealed_hostd_matches_only_sealed_hostd_invocations() {
        assert!(should_dispatch_sealed_hostd(&args(&[
            "hogman",
            "hostd",
            "serve",
            "--config",
            "/etc/hogman/hostd.json",
        ])));
        assert!(should_dispatch_sealed_hostd(&args(&[
            "/hogman",
            "hostd",
            "sidecar",
            "--config",
            "/etc/hogman/hostd.json",
        ])));
        assert!(should_dispatch_sealed_hostd(&args(&[
            "/hogman",
            "hostd",
            "bridge",
            "--check-unix",
            "/run/hogman-in/app.sock",
        ])));
        assert!(should_dispatch_sealed_hostd(&args(&[
            "hogman",
            "hostd",
            "--version",
        ])));
        assert!(should_dispatch_sealed_hostd(&args(&[
            "hogman", "hostd", "--help",
        ])));
        assert!(should_dispatch_sealed_hostd(&args(&["hogman", "hostd"])));

        // Workstation config generator and client commands must NOT take the sealed fast path.
        assert!(!should_dispatch_sealed_hostd(&args(&[
            "hogman",
            "hostd",
            "init-config",
        ])));
        assert!(!should_dispatch_sealed_hostd(&args(&["hogman", "daemon"])));
        assert!(!should_dispatch_sealed_hostd(&args(&[
            "hogman",
            "--version",
        ])));
        assert!(!should_dispatch_sealed_hostd(&args(&["hogman"])));
        assert!(!should_dispatch_sealed_hostd(&args(&[])));

        // Multi-call native messaging host argv0 always bypasses sealed hostd dispatch.
        assert!(!should_dispatch_sealed_hostd(&args(&[
            "hogman-native-host",
            "hostd",
            "serve",
        ])));
        assert!(!should_dispatch_sealed_hostd(&args(&[
            "/usr/local/bin/hogman-native-host.exe",
            "hostd",
            "serve",
        ])));
    }
}
