//! Hogman V2 hot-only desktop platform utilities (Layer 1, `RT-15` clean):
//! - Local IPC transport (`ipc_transport`), Unix domain socket hardening (`unix_sock`),
//!   Windows named-pipe stdio framing (`win_pipe_frame`), ephemeral ALPN stream client
//!   (`ephemeral_stream`), and local app-message IPC (`app_msg`)
//! - Cross-process exclusive `daemon.lock` and rotating secret-scrubbing `daemon.log` (`lock_log`)
//! - Pure-safe loopback peer UID/SID verification (`peer_uid`), exclusive loopback socket binds
//!   (`net_bind`), static 1-line PAC generation (`pac`), Windows SDDL/ACL verifier (`windows_acl`),
//!   default-browser launcher (`browser_open`), and per-user background service managers (`service`)
//!
//! Strictly excludes cold `sk_owner` custody (`hogman-owner-keys`, `argon2`), `hogman-client-ops`,
//! `hogman-host-ops`, `hogman-hostd`, `hogman-acme`, `hogman-daemon`, `hogman-cli`, `hogman-tui`,
//! and `reqwest`.

#![forbid(unsafe_code)]

pub mod app_msg;
pub mod browser_open;
pub mod ephemeral_stream;
pub mod ipc_transport;
pub mod lock_log;
pub mod net_bind;
pub mod pac;
pub mod peer_uid;
pub mod service;
pub mod unix_sock;
pub mod win_pipe_frame;
pub mod windows_acl;

use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) use hogman_client_core::{CliError, Result, dev_guard, registry_client, state};

static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Returns `true` while the interactive VT100 TUI owns the alternate screen.
pub fn is_tui_active() -> bool {
    TUI_ACTIVE.load(Ordering::Acquire)
}

/// Sets whether the interactive VT100 TUI currently owns the alternate screen.
pub fn set_tui_active(active: bool) {
    TUI_ACTIVE.store(active, Ordering::Release);
}

#[cfg(test)]
mod rt15_boundary_tests {
    use std::path::Path;

    use hogman_dag::test_support::lock_boundary::LockGraph;

    #[test]
    fn rt15_desktop_platform_hot_only_isolation() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(graph) = LockGraph::from_manifest_dir(manifest_dir) else {
            eprintln!("skipping Cargo.lock boundary check: relocated test binary without checkout");
            return;
        };

        let cargo_toml =
            std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
        assert!(
            !cargo_toml.contains("dev-client ="),
            "RT-12a violation: hogman-desktop-platform/Cargo.toml must not define `dev-client`"
        );
        assert!(
            !cargo_toml.contains("test-support ="),
            "hogman-desktop-platform/Cargo.toml must not define `test-support`"
        );

        graph.assert_direct_workspace_allowlist(
            "hogman-desktop-platform",
            &[
                "hogman-dag",
                "hogman-net",
                "hogman-client-core",
                "hogman-win-proc",
                "hogman-darwin-proc",
            ],
        );

        let visited = graph.transitive_closure("hogman-desktop-platform");
        assert!(
            visited.len() > 10,
            "sanity check: expected non-trivial transitive closure for hogman-desktop-platform, got {}",
            visited.len()
        );

        let forbidden = [
            "hogman-owner-keys",
            "argon2",
            "hogman-client-ops",
            "hogman-host-ops",
            "hogman-hostd",
            "hogman-acme",
            "hogman-daemon",
            "hogman-cli",
            "hogman-tui",
            "hogman-api-server",
            "hogman-send",
            "hogman-test-support",
            "clap",
            "ratatui",
            "crossterm",
            "axum",
            "toml",
        ];
        graph.assert_forbidden_transitive("hogman-desktop-platform", &forbidden);
        LockGraph::assert_forbidden_in_cargo_toml(manifest_dir, &forbidden);
        LockGraph::assert_forbidden_in_cargo_toml(manifest_dir, &["reqwest"]);
    }
}
