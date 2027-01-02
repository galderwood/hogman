//! Hogman V2 desktop client library: hardened blind `CONNECT` PQ SNI-pinning proxy,
//! read-only Native Messaging host, static 1-line PAC generator, client state/keychain/
//! quarantine store, direct-only game tunnel client, and `hogman doctor` diagnostics.

#![forbid(unsafe_code)]

pub mod cli;
pub mod doctor;
pub mod manifest;
pub mod update;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    pub use crate::cli::ScriptedIo;
}

pub use hogman_tui as tui;

pub use hogman_client_core::{CliError, Result, config, registry_client};
pub use hogman_desktop_platform::{net_bind, pac, peer_uid, service};
pub use hogman_daemon::{
    blind_proxy, browser_setup, daemon, native_host, stream_forward,
};

/// Unified `ops` re-export shim combining mobile-clean `hogman_client_ops::ops` with desktop
/// host-publishing and service-uninstall wrappers from `hogman_host_ops`.
pub mod ops {
    pub use hogman_client_ops::ops::*;
    pub use hogman_host_ops::{
        AutoRepublishHostSharesOutcome, AutoRepublishHostSharesPlan, GAME_PORT_DENYLIST,
        GAME_PORT_MIN, HostSharesCasToken, LOCAL_SHARES_FILE_VERSION, LOCAL_STREAMS_FILE_VERSION,
        LocalAllowedPeers, LocalShareKind, LocalShareSpec, LocalSharesFile, LocalStreamSpec,
        LocalStreamsFile, MAX_LOCAL_STREAMS_FILE_BYTES, MAX_PERSISTENT_STREAMS_PER_PEN,
        MAX_STREAM_ALLOWED_PEERS, PreparedAutoRepublishHostShares, PreparedHostSharesOutcome,
        PreparedHostSharesTx, PublishHostShareOutcome, PublishHostShareRequest,
        PublishHostStreamOutcome, PublishHostStreamRequest, PublishShareForPenOutcome,
        PublishShareTarget, RemoveHostShareOutcome, RemoveHostStreamOutcome,
        TargetValidationPolicy, apply_host_shares_tx_pins,
        auto_republish_local_host_shares_for_sync, build_merged_host_share_entries,
        commit_auto_republish_local_host_shares, commit_host_shares_tx_record,
        compute_host_share_entries_hash, default_shares_file_path, default_streams_file_path,
        emit_ct_log_notice_once, execute_leave_pen, execute_recover_rotate_owner,
        execute_recover_rotate_owner_with_options, format_ct_log_visibility_notice,
        infer_publish_target, infer_publish_target_with_base_dir, is_denied_game_port,
        load_local_shares_file_optional, load_verified_host_context_hot_only,
        next_host_shares_seq_for_record, prepare_auto_republish_local_host_shares,
        prepare_host_shares_tx, publish_host_share, publish_host_stream_service,
        publish_host_stream_service_with_validator, publish_share_for_pen, recover_rotate_owner,
        remove_host_share, remove_host_stream_service, remove_share_for_pen,
        restore_host_streams_file, resume_staged_recovery, save_local_shares_file,
        should_emit_ct_log_notice_before_write, sync_pen_once,
        validate_and_advance_host_shares_record, validate_folder_target, validate_game_port,
        validate_game_target, validate_web_target, wipe_pen_local_state,
    };
}

// Compile-time RT-2 / RT-12 invariant: `hogman-cli`'s `dev-client` feature must always match
// `hogman-client-core::dev_guard::IS_DEV_CLIENT`.
const _: () = {
    assert!(hogman_client_core::dev_guard::IS_DEV_CLIENT == cfg!(feature = "dev-client"));
};

/// Unified `state` re-export shim combining hot-only `hogman_client_core::state` with cold
/// owner custody in `hogman_owner_keys`.
pub mod state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

/// Thin `dev_guard` shim binding `hogman-cli`'s compiled-in production release/promotion signing
/// key pins (kept in `update/verifier.rs` as the single source of truth) into
/// `hogman_client_core::dev_guard`.
pub mod dev_guard {
    use http::HeaderMap;

    use crate::Result;
    use crate::update::{
        PINNED_ED25519_SPKI_B64, PINNED_MLDSA87_PUB_B64, PINNED_PROMOTION_ED25519_SPKI_B64,
        PINNED_PROMOTION_MLDSA87_PUB_B64,
    };

    pub use hogman_client_core::dev_guard::{
        BUILD_CHANNEL_TAG, CLI_BINARY_NAME, CLI_VERSION_DISPLAY, DEFAULT_ACME_NS1_URL,
        DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, DEFAULT_SIGNUP_URL, DEV_CLIENT_UPDATE_REFUSED_MSG,
        DEV_DEFAULT_ACME_NS1_URL, DEV_DEFAULT_PEN_APEX, DEV_DEFAULT_REGISTRY_URL,
        DEV_DEFAULT_SIGNUP_URL, IS_DEV_CLIENT, ReleasePinRefs, check_not_prod_domain,
        check_not_prod_http_response_headers_with_pins, check_not_prod_registry_metadata,
        check_not_prod_signing_key_with_pins, check_not_prod_state_dir_with_env,
        check_not_prod_url, check_not_prod_url_str, default_state_dir, ensure_not_prod_state_dir,
        is_forbidden_prod_host, is_pinned_prod_signing_key_with_pins,
        prod_default_state_dir_roots, reject_prod_domain_in_dev_client,
        reject_prod_http_response_headers_in_dev_client_with_pins,
        reject_prod_registry_metadata_in_dev_client,
        reject_prod_signing_key_in_dev_client_with_pins, reject_prod_url_in_dev_client,
        reject_prod_url_str_in_dev_client, resolve_default_state_dir,
    };

    /// Compiled-in production release and promotion signing key pins from `update/verifier.rs`.
    pub const PROD_RELEASE_PINS: ReleasePinRefs<'static> = ReleasePinRefs {
        ed25519_spki_b64: PINNED_ED25519_SPKI_B64,
        promotion_ed25519_spki_b64: PINNED_PROMOTION_ED25519_SPKI_B64,
        mldsa87_pub_b64: PINNED_MLDSA87_PUB_B64,
        promotion_mldsa87_pub_b64: PINNED_PROMOTION_MLDSA87_PUB_B64,
    };

    /// Registers `PROD_RELEASE_PINS` into `hogman_client_core::dev_guard` for `RegistryClient`
    /// and shared HTTP response-header checks.
    pub fn register_prod_release_pins() {
        hogman_client_core::dev_guard::register_prod_release_pins(PROD_RELEASE_PINS);
    }

    /// Returns `true` iff `raw` matches any compiled-in production signing public key pin.
    pub fn is_pinned_prod_signing_key(raw: &str) -> bool {
        is_pinned_prod_signing_key_with_pins(raw, PROD_RELEASE_PINS)
    }

    /// Rejects any server-provided signing key matching a compiled-in production pin.
    pub fn check_not_prod_signing_key(label: &str, raw: &str) -> Result<()> {
        check_not_prod_signing_key_with_pins(label, raw, PROD_RELEASE_PINS)
    }

    /// Inspects HTTP response headers against production identity markers, domains, and compiled-in
    /// production signing key pins.
    pub fn check_not_prod_http_response_headers(label: &str, headers: &HeaderMap) -> Result<()> {
        check_not_prod_http_response_headers_with_pins(label, headers, PROD_RELEASE_PINS)
    }

    /// Feature-gated wrapper around [`check_not_prod_signing_key`].
    #[inline]
    pub fn reject_prod_signing_key_in_dev_client(label: &str, raw: &str) -> Result<()> {
        reject_prod_signing_key_in_dev_client_with_pins(label, raw, PROD_RELEASE_PINS)
    }

    /// Feature-gated wrapper around [`check_not_prod_http_response_headers`].
    #[inline]
    pub fn reject_prod_http_response_headers_in_dev_client(
        label: &str,
        headers: &HeaderMap,
    ) -> Result<()> {
        reject_prod_http_response_headers_in_dev_client_with_pins(label, headers, PROD_RELEASE_PINS)
    }
}

#[cfg(test)]
pub(crate) use hogman_test_support::mock_registry;

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// CLI version string displayed by `--version` (annotated under `--features dev-client`).
pub use dev_guard::CLI_VERSION_DISPLAY;

fn format_safe_stderr_error(err: &(impl std::fmt::Display + ?Sized)) -> String {
    let redacted = registry_client::redact_invite_tokens(&format!("{err:#}"));
    format!("Error: {}", cli::sanitize_cli_display(&redacted))
}

/// Shared binary entrypoint for the `hogman` executable.
///
/// Dispatches multi-call Native Messaging host invocations (`hogman-native-host`) directly and
/// routes all other invocations through the standard client CLI.
pub fn run_entrypoint() -> ExitCode {
    dev_guard::register_prod_release_pins();
    let raw_args: Vec<OsString> = std::env::args_os().collect();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("{}", format_safe_stderr_error(&err));
            return ExitCode::FAILURE;
        }
    };
    // Run `rt.block_on` on a dedicated 8 MiB thread rather than the OS main thread
    // (which defaults to 1 MiB on Windows, where deeply nested async CLI futures can overflow).
    match std::thread::Builder::new()
        .name("hogman-main".to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let exit_code = rt.block_on(Box::pin(async_entrypoint(raw_args)));
            let _ = std::io::Write::flush(&mut std::io::stdout());
            let _ = std::io::Write::flush(&mut std::io::stderr());
            rt.shutdown_timeout(std::time::Duration::from_millis(200));
            exit_code
        }) {
        Ok(handle) => match handle.join() {
            Ok(code) => code,
            Err(_) => {
                eprintln!("Error: hogman main thread panicked");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("{}", format_safe_stderr_error(&err));
            ExitCode::FAILURE
        }
    }
}

fn print_cli_error(err: &anyhow::Error) {
    let use_color = cli::stderr_color(false);
    let wrap_width = std::io::stderr().is_terminal().then_some(cli::WRAP_WIDTH);
    eprintln!("{}", cli::format_cli_error(err, use_color, wrap_width));
}

/// Default `tracing_subscriber::EnvFilter` directive for `hogman daemon` when `RUST_LOG`
/// is unset (`FRIC-022`): keeps general daemon logs at `warn` while enabling opt-in
/// `hogman::stream_request` logs (`log_requests = true` in `hogman.toml`) at `info`.
pub const DEFAULT_DAEMON_TRACING_FILTER: &str = "warn,hogman::stream_request=info";

/// Default `tracing_subscriber::EnvFilter` directive for `--verbose` CLI commands when
/// `RUST_LOG` is unset (`FRIC-035`).
pub const VERBOSE_CLI_TRACING_FILTER: &str =
    "warn,hogman_cli=debug,hogman_client_core=debug,hogman_desktop_platform=debug,hogman_client_ops=debug,hogman_host_ops=debug,hogman_owner_keys=debug,hogman_api_server=debug,hogman_daemon=debug,hogman_tui=debug,hogman_net=debug,hogman_hostd=debug";

/// Default `tracing_subscriber::EnvFilter` directive for `hogman --verbose daemon` when
/// `RUST_LOG` is unset (`FRIC-035`).
pub const VERBOSE_DAEMON_TRACING_FILTER: &str =
    "warn,hogman_cli=debug,hogman_client_core=debug,hogman_desktop_platform=debug,hogman_client_ops=debug,hogman_host_ops=debug,hogman_owner_keys=debug,hogman_api_server=debug,hogman_daemon=debug,hogman_tui=debug,hogman_net=debug,hogman_hostd=debug,hogman::stream_request=info";

/// Builds the default [`EnvFilter`] for `hogman daemon` when `RUST_LOG` is unset.
pub fn default_daemon_env_filter() -> EnvFilter {
    EnvFilter::new(DEFAULT_DAEMON_TRACING_FILTER)
}

/// Returns the default `tracing_subscriber::EnvFilter` directive string for `(is_daemon, verbose)`
/// when `RUST_LOG` is unset (`FRIC-022`, `FRIC-035`).
pub fn default_cli_tracing_directive(is_daemon: bool, verbose: bool) -> &'static str {
    match (is_daemon, verbose) {
        (true, true) => VERBOSE_DAEMON_TRACING_FILTER,
        (true, false) => DEFAULT_DAEMON_TRACING_FILTER,
        (false, true) => VERBOSE_CLI_TRACING_FILTER,
        (false, false) => "warn",
    }
}

/// Builds the default [`EnvFilter`] for CLI / daemon invocations when `RUST_LOG` is unset.
pub fn default_cli_env_filter(is_daemon: bool, verbose: bool) -> EnvFilter {
    EnvFilter::new(default_cli_tracing_directive(is_daemon, verbose))
}

fn init_cli_tracing(is_daemon: bool, verbose: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| default_cli_env_filter(is_daemon, verbose));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(tui::tracing_sink::TuiAwareMakeWriter)
        .try_init();
}

async fn async_entrypoint(raw_args: Vec<OsString>) -> ExitCode {
    dev_guard::register_prod_release_pins();
    hogman_net::ensure_crypto_provider();

    // Multi-call Native Messaging dispatch: when invoked as `hogman-native-host`
    // (or `hogman-native-host.exe`) by Chrome/Brave/Edge/Arc/Vivaldi/Firefox/LibreWolf,
    // bypass `clap` and pass raw browser caller origin arguments (`argv[1..]`) directly
    // to the fail-closed origin verifier and stdio loop.
    if let Some((argv0, rest)) = raw_args.split_first()
        && native_host::is_native_host_argv0(argv0)
    {
        init_cli_tracing(false, false);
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
    init_cli_tracing(
        matches!(parsed.command, cli::Commands::Daemon { .. }),
        parsed.verbose,
    );
    if let Err(err) = Box::pin(cli::run_cli(parsed)).await {
        print_cli_error(&err);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod entrypoint_tests {
    use super::*;

    #[test]
    fn format_safe_stderr_error_scrubs_secrets_and_ansi_and_preserves_causes() {
        let root = anyhow::anyhow!("bad \x1b[31mhoginv_secret123\x1b[0m and PIG-AB12-CD34");
        let wrapped = root.context("hostd startup failed");
        let rendered = format_safe_stderr_error(&wrapped);
        assert!(rendered.starts_with("Error: hostd startup failed: "));
        assert!(rendered.contains("[REDACTED_INVITE_TOKEN]"));
        assert!(rendered.contains("[REDACTED_CLAIM_CODE]"));
        assert!(!rendered.contains("hoginv_secret123"));
        assert!(!rendered.contains("PIG-AB12-CD34"));
        assert!(!rendered.contains('\x1b'));
    }

    #[test]
    fn fric022_default_daemon_env_filter_enables_stream_request_info_and_keeps_general_warn() {
        use std::io;
        use std::sync::{Arc, Mutex};

        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        struct BufWriter(Arc<Mutex<Vec<u8>>>);

        impl io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(Arc::clone(&self.0))
            }
        }

        let filter = default_daemon_env_filter();
        let rendered_filter = filter.to_string();
        assert!(
            rendered_filter.contains("hogman::stream_request=info"),
            "default daemon EnvFilter must include hogman::stream_request=info: {rendered_filter}"
        );
        assert!(
            rendered_filter.contains("warn"),
            "default daemon EnvFilter must keep general logs at warn: {rendered_filter}"
        );

        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(default_daemon_env_filter())
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&buf)))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: "hogman::stream_request",
                service = "demo-svc",
                peer = "0123456789ab",
                outcome = "accepted",
                "ALPN_STREAM request"
            );
            tracing::info!(
                target: "hogman_cli::daemon",
                "suppressed general daemon info"
            );
            tracing::warn!(
                target: "hogman_cli::daemon",
                "visible general daemon warn"
            );
        });

        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            out.contains("ALPN_STREAM request") && out.contains("demo-svc"),
            "hogman::stream_request=info event must be emitted by default daemon filter: {out:?}"
        );
        assert!(
            !out.contains("suppressed general daemon info"),
            "general daemon INFO must remain suppressed under default daemon filter: {out:?}"
        );
        assert!(
            out.contains("visible general daemon warn"),
            "general daemon WARN must be emitted under default daemon filter: {out:?}"
        );
    }

    #[test]
    fn fric035_verbose_tracing_filter_enables_hogman_debug_and_preserves_daemon_stream_request() {
        use std::io;
        use std::sync::{Arc, Mutex};

        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        struct BufWriter(Arc<Mutex<Vec<u8>>>);

        impl io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(Arc::clone(&self.0))
            }
        }

        assert_eq!(default_cli_tracing_directive(false, false), "warn");
        assert_eq!(
            default_cli_tracing_directive(true, false),
            DEFAULT_DAEMON_TRACING_FILTER
        );
        assert_eq!(
            default_cli_tracing_directive(false, true),
            VERBOSE_CLI_TRACING_FILTER
        );
        assert_eq!(
            default_cli_tracing_directive(true, true),
            VERBOSE_DAEMON_TRACING_FILTER
        );

        let cli_buf = Arc::new(Mutex::new(Vec::new()));
        let cli_sub = tracing_subscriber::fmt()
            .with_env_filter(default_cli_env_filter(false, true))
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&cli_buf)))
            .finish();

        tracing::subscriber::with_default(cli_sub, || {
            tracing::debug!(target: "hogman_cli::stream_forward", "cli debug visible");
            tracing::debug!(target: "hogman_net::direct", "net debug visible");
            tracing::debug!(target: "hogman_hostd::stream_host", "hostd debug visible");
            tracing::debug!(target: "iroh::net", "third party debug suppressed");
            tracing::warn!(target: "iroh::net", "third party warn visible");
        });

        let cli_out = String::from_utf8(cli_buf.lock().unwrap().clone()).unwrap();
        assert!(cli_out.contains("cli debug visible"), "{cli_out}");
        assert!(cli_out.contains("net debug visible"), "{cli_out}");
        assert!(cli_out.contains("hostd debug visible"), "{cli_out}");
        assert!(!cli_out.contains("third party debug suppressed"), "{cli_out}");
        assert!(cli_out.contains("third party warn visible"), "{cli_out}");

        let daemon_buf = Arc::new(Mutex::new(Vec::new()));
        let daemon_sub = tracing_subscriber::fmt()
            .with_env_filter(default_cli_env_filter(true, true))
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&daemon_buf)))
            .finish();

        tracing::subscriber::with_default(daemon_sub, || {
            tracing::debug!(target: "hogman_net::direct", "daemon net debug visible");
            tracing::info!(target: "hogman::stream_request", "daemon stream request info visible");
        });

        let daemon_out = String::from_utf8(daemon_buf.lock().unwrap().clone()).unwrap();
        assert!(daemon_out.contains("daemon net debug visible"), "{daemon_out}");
        assert!(
            daemon_out.contains("daemon stream request info visible"),
            "{daemon_out}"
        );

        // Verify `--verbose` help wording warns that output includes pen and peer IDs.
        let root_help = <cli::Cli as clap::CommandFactory>::command()
            .render_help()
            .to_string();
        assert!(
            root_help.contains("--verbose")
                && root_help.contains("pen and peer IDs")
                && root_help.contains("publicly"),
            "`hogman --help` must warn that --verbose output includes pen and peer IDs:\n{root_help}"
        );
    }
}
