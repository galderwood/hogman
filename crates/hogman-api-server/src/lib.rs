//! Opt-in local developer API server (`<state_dir>/api/api.sock` HTTP/JSON/SSE and
//! `<state_dir>/api/dial.sock` `ALPN_STREAM` dialer), isolated `developer_api.json` config loader,
//! and metadata-only [`DaemonEventBus`].
//!
//! Hard `RT-15` Cargo boundary (`#5608`): this crate depends ONLY on `{hogman-dag, hogman-net,
//! hogman-client-core, hogman-desktop-platform}` among workspace crates — strictly zero
//! `hogman-owner-keys`, zero `argon2`, zero `hogman-client-ops`, zero `hogman-host-ops`,
//! zero `hogman-daemon`, zero `hogman-hostd`, and zero `hogman-cli`.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! `hogman_client_core::dev_guard::IS_DEV_CLIENT` without defining a local `dev-client` feature
//! (`RT-12a`).

#![forbid(unsafe_code)]

pub mod api_dial;
pub mod api_listen;
pub mod api_server;
pub mod api_traits;
pub mod developer_api_config;
pub mod events;

pub use api_dial::{
    API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS, API_DIAL_DEFAULT_RELAY_TIMEOUT_MS,
    API_DIAL_HANDSHAKE_TIMEOUT, API_DIAL_MAX_TIMEOUT_MS, API_DIAL_MIN_TIMEOUT_MS,
    API_DIAL_PRE_ACK_PIPELINING_MESSAGE, API_DIAL_SOCKET_FILE_NAME, API_DIAL_TOKEN_BUCKET_BURST,
    API_DIAL_TOKEN_BUCKET_REFILL_PER_SEC, API_DIAL_UNIFORM_DENIED_MESSAGE, ApiDialError,
    ApiDialErrorCode, ApiDialRequest, ApiDialServerLimits, MAX_API_DIAL_GLOBAL_STREAMS,
    MAX_API_DIAL_HANDSHAKES, MAX_API_DIAL_PER_PEER_STREAMS, MAX_API_DIAL_REQUEST_BYTES,
    PerPeerSemaphoreMap, PerPeerStreamPermit, TokenBucketRateLimiter, default_api_dial_socket_path,
    resolve_api_dial_socket_path, validate_api_dial_request,
};
#[cfg(unix)]
pub use api_dial::{ApiDialServerState, BoundApiDialSocket, UnixApiDialServer, unlink_owned_socket};
pub use api_listen::{
    API_LISTEN_DEFAULT_TTL_SECS, API_LISTEN_MAX_TTL_SECS, API_LISTEN_MIN_TTL_SECS,
    API_LISTEN_SOCKET_FILE_NAME, ApiListenRequest, ApiListenServerLimits,
    MAX_API_LISTEN_ALLOWED_PEERS, MAX_API_LISTEN_CONCURRENT, MAX_API_LISTEN_HANDSHAKES,
    MAX_API_LISTEN_REQUEST_BYTES, default_api_listen_socket_path, resolve_api_listen_socket_path,
    validate_api_listen_request,
};
#[cfg(unix)]
pub use api_listen::{ApiListenServerState, BoundApiListenSocket, UnixApiListenServer};
pub use api_server::{
    API_HEADER_READ_TIMEOUT, API_POST_RATE_LIMIT_PER_MIN, API_READ_RATE_LIMIT_PER_MIN,
    API_SOCKET_DIR_NAME, API_SOCKET_FILE_NAME, ApiServerLimits, ApiServerState,
    MAX_API_CONCURRENT_CONNS, MAX_API_EVENT_STREAMS, MAX_API_POST_MESSAGE_BODY_BYTES,
    MAX_API_POST_SHOUT_BODY_BYTES, default_api_socket_dir, default_api_socket_path,
    verify_api_peer_uid,
};
#[cfg(unix)]
pub use api_server::{BoundApiSocket, UnixDeveloperApiServer};
pub use api_traits::{
    AcceptedApiEphemeralStream, ApiBoxFuture, ApiDialParams, ApiDialTarget,
    ApiEphemeralStreamHost, ApiListenParams, ApiPoboxSender, ApiProxyPortLookup,
    ApiRegisteredEphemeralListener, ApiStreamDialer, OpenedApiStream,
};
pub use developer_api_config::{
    DEVELOPER_API_CONFIG_FILENAME, DeveloperApiConfig, MAX_ALLOWED_DIAL_SERVICES, MAX_ALLOWED_PENS,
    MAX_DEVELOPER_API_CONFIG_BYTES, PenAllowMatch, developer_api_config_path,
    load_developer_api_config,
};
pub use events::{
    DAEMON_EVENT_BUS_CAPACITY, DaemonEvent, DaemonEventBus, PenEventSnapshot,
    diff_pen_event_snapshots, format_directory_etag, pen_revoked_event,
};

#[cfg(test)]
mod rt15_boundary_tests {
    use std::path::Path;

    use hogman_dag::test_support::lock_boundary::LockGraph;

    #[test]
    fn rt15_crate_boundary_api_server_excludes_owner_keys_and_argon2() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(graph) = LockGraph::from_manifest_dir(manifest_dir) else {
            eprintln!("skipping Cargo.lock boundary check: relocated test binary without checkout");
            return;
        };
        let api_toml =
            std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

        // RT-12a check: hogman-api-server MUST NOT define a `dev-client` feature.
        assert!(
            !api_toml.contains("dev-client ="),
            "RT-12a violation: hogman-api-server/Cargo.toml must not define a `dev-client` feature"
        );

        // 1. Direct workspace dependencies in Cargo.toml & Cargo.lock must be strictly limited to
        //    `{hogman-dag, hogman-net, hogman-client-core, hogman-desktop-platform}`.
        graph.assert_direct_workspace_allowlist(
            "hogman-api-server",
            &[
                "hogman-dag",
                "hogman-net",
                "hogman-client-core",
                "hogman-desktop-platform",
            ],
        );

        // 2. Full transitive closure in Cargo.lock via BFS.
        let visited = graph.transitive_closure("hogman-api-server");
        assert!(
            visited.len() > 10,
            "sanity check: expected non-trivial transitive closure for hogman-api-server, got {}",
            visited.len()
        );

        // Strict transitive workspace-crate allowlist (`hogman-darwin-proc`/`hogman-win-proc` via
        // `hogman-desktop-platform`/`hogman-client-core` target-gated deps; `netwatch` via
        // `[patch.crates-io]` in `hogman-net`).
        graph.assert_workspace_allowlist(
            "hogman-api-server",
            &[
                "hogman-api-server",
                "hogman-client-core",
                "hogman-desktop-platform",
                "hogman-net",
                "hogman-dag",
                "hogman-darwin-proc",
                "hogman-win-proc",
                "netwatch",
            ],
        );

        // Explicit denylist in BOTH transitive Cargo.lock BFS AND direct Cargo.toml text.
        let forbidden = [
            "hogman-owner-keys",
            "argon2",
            "hogman-client-ops",
            "hogman-host-ops",
            "hogman-daemon",
            "hogman-hostd",
            "hogman-acme",
            "hogman-send",
            "hogman-tui",
            "hogman-cli",
            "hogman-mobile",
            "hogman-test-support",
            "axum",
            "clap",
            "ratatui",
            "crossterm",
            "toml",
        ];
        graph.assert_forbidden_transitive("hogman-api-server", &forbidden);
        LockGraph::assert_forbidden_in_cargo_toml(manifest_dir, &forbidden);
    }
}
