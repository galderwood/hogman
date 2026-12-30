//! Opt-in local developer API server (`<state_dir>/api/api.sock` HTTP/JSON/SSE and
//! `<state_dir>/api/dial.sock` `ALPN_STREAM` dialer), isolated `developer_api.json` config loader,
//! and metadata-only [`DaemonEventBus`].
//!
//! Hard `RT-15` Cargo boundary (`#5608`): this crate depends ONLY on `{hogman-dag, hogman-net,
//! hogman-client-core}` among workspace crates — strictly zero `hogman-owner-keys`, zero `argon2`,
//! zero `hogman-client-ops`, zero `hogman-daemon`, zero `hogman-hostd`, and zero `hogman-cli`.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! `hogman_client_core::dev_guard::IS_DEV_CLIENT` without defining a local `dev-client` feature
//! (`RT-12a`).

#![forbid(unsafe_code)]

pub mod api_dial;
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
    ApiBoxFuture, ApiDialParams, ApiPoboxSender, ApiProxyPortLookup, ApiStreamDialer,
    OpenedApiStream,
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
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::path::Path;

    #[test]
    fn rt15_crate_boundary_api_server_excludes_owner_keys_and_argon2() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let lock_path = workspace_root.join("Cargo.lock");
        if !lock_path.is_file() {
            eprintln!("skipping Cargo.lock boundary check: relocated test binary without checkout");
            return;
        }
        let lock_src = std::fs::read_to_string(&lock_path).expect("read Cargo.lock");
        let api_toml =
            std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

        // RT-12a check: hogman-api-server MUST NOT define a `dev-client` feature.
        assert!(
            !api_toml.contains("dev-client ="),
            "RT-12a violation: hogman-api-server/Cargo.toml must not define a `dev-client` feature"
        );

        #[derive(Default)]
        struct LockPkg {
            has_source: bool,
            deps: Vec<String>,
        }

        let mut packages: BTreeMap<String, LockPkg> = BTreeMap::new();
        let mut cur_name: Option<String> = None;
        let mut cur_pkg = LockPkg::default();
        let mut in_deps_array = false;

        let flush = |packages: &mut BTreeMap<String, LockPkg>,
                     cur_name: &mut Option<String>,
                     cur_pkg: &mut LockPkg| {
            if let Some(name) = cur_name.take() {
                let entry = packages.entry(name).or_default();
                entry.has_source |= cur_pkg.has_source;
                entry.deps.append(&mut cur_pkg.deps);
            }
            *cur_pkg = LockPkg::default();
        };

        for raw_line in lock_src.lines() {
            let line = raw_line.trim();
            if line == "[[package]]" {
                flush(&mut packages, &mut cur_name, &mut cur_pkg);
                in_deps_array = false;
                continue;
            }
            if in_deps_array {
                if line == "]" {
                    in_deps_array = false;
                    continue;
                }
                if let Some(quoted) = line.strip_prefix('"')
                    && let Some(end) = quoted.find('"')
                    && let Some(dep_name) = quoted[..end].split_whitespace().next()
                {
                    cur_pkg.deps.push(dep_name.to_owned());
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("name = \"")
                && let Some(end) = rest.find('"')
            {
                cur_name = Some(rest[..end].to_owned());
            } else if line.starts_with("source = \"") {
                cur_pkg.has_source = true;
            } else if line.starts_with("dependencies = [") {
                if line.ends_with(']') {
                    for part in line.split('"').skip(1).step_by(2) {
                        if let Some(dep_name) = part.split_whitespace().next() {
                            cur_pkg.deps.push(dep_name.to_owned());
                        }
                    }
                } else {
                    in_deps_array = true;
                }
            }
        }
        flush(&mut packages, &mut cur_name, &mut cur_pkg);

        let api_pkg = packages
            .get("hogman-api-server")
            .expect("Cargo.lock must contain hogman-api-server");

        // 1. Direct workspace dependencies in Cargo.toml & Cargo.lock must be strictly limited to
        //    `{hogman-dag, hogman-net, hogman-client-core}`.
        let allowed_direct_workspace: BTreeSet<&str> =
            ["hogman-dag", "hogman-net", "hogman-client-core"]
                .into_iter()
                .collect();
        for dep in &api_pkg.deps {
            let is_workspace_pkg = packages.get(dep).is_some_and(|p| !p.has_source)
                || dep.starts_with("hogman-");
            if is_workspace_pkg {
                assert!(
                    allowed_direct_workspace.contains(dep.as_str()),
                    "RT-15 crate-boundary violation: hogman-api-server directly depends on disallowed workspace crate '{dep}'"
                );
            }
        }

        // 2. Full transitive closure in Cargo.lock via BFS.
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        visited.insert("hogman-api-server".to_owned());
        queue.push_back("hogman-api-server".to_owned());
        while let Some(pkg_name) = queue.pop_front() {
            if let Some(pkg) = packages.get(&pkg_name) {
                for dep in &pkg.deps {
                    if visited.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }
        }
        assert!(
            visited.len() > 10,
            "sanity check: expected non-trivial transitive closure for hogman-api-server, got {}",
            visited.len()
        );

        // Strict transitive workspace-crate allowlist (`hogman-darwin-proc`/`hogman-win-proc` via
        // `hogman-client-core` target-gated deps; `netwatch` via `[patch.crates-io]` in `hogman-net`).
        let allowed_workspace_crates: BTreeSet<&str> = [
            "hogman-api-server",
            "hogman-client-core",
            "hogman-net",
            "hogman-dag",
            "hogman-darwin-proc",
            "hogman-win-proc",
            "netwatch",
        ]
        .into_iter()
        .collect();
        for pkg_name in &visited {
            let is_workspace_pkg = packages.get(pkg_name).is_some_and(|p| !p.has_source)
                || pkg_name.starts_with("hogman-");
            if is_workspace_pkg {
                assert!(
                    allowed_workspace_crates.contains(pkg_name.as_str()),
                    "RT-15 crate-boundary violation: hogman-api-server transitively depends on disallowed workspace crate '{pkg_name}'"
                );
            }
        }

        // Explicit denylist in BOTH transitive Cargo.lock BFS AND direct Cargo.toml text.
        let forbidden = [
            "hogman-owner-keys",
            "argon2",
            "hogman-client-ops",
            "hogman-daemon",
            "hogman-hostd",
            "hogman-acme",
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
        // Strip comments from Cargo.toml before checking direct dependency references so prose
        // comments documenting the boundary don't self-trigger.
        let toml_code: String = api_toml
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for denied in forbidden {
            assert!(
                !visited.contains(denied),
                "RT-15 crate-boundary violation: hogman-api-server transitively depends on forbidden crate '{denied}'"
            );
            assert!(
                !toml_code.contains(&format!("{denied} "))
                    && !toml_code.contains(&format!("{denied}.workspace"))
                    && !toml_code.contains(&format!("{denied}=")),
                "RT-15 crate-boundary violation: hogman-api-server/Cargo.toml directly references forbidden crate '{denied}'"
            );
        }
    }
}
