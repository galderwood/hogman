//! Hogman V2 mobile-clean pen, membership, directory, share resolution, PO Box, recovery, and
//! sync operations shared between desktop (`hogman` CLI, `DaemonRuntime`, `hogman vt100`) and
//! mobile targets.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! [`hogman_client_core::dev_guard::IS_DEV_CLIENT`] without defining a local `dev-client`
//! feature (`RT-12a`).

#![forbid(unsafe_code)]

pub mod ops;

pub(crate) use hogman_client_core::{CliError, Result, config, dev_guard, registry_client};

pub(crate) mod state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

#[cfg(test)]
pub(crate) use hogman_test_support::mock_registry;

#[cfg(test)]
mod mobile_boundary_tests {
    use std::path::Path;

    use hogman_dag::test_support::lock_boundary::LockGraph;

    #[test]
    fn mobile_clean_client_ops_crate_boundary() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(graph) = LockGraph::from_manifest_dir(manifest_dir) else {
            eprintln!("skipping Cargo.lock boundary check: relocated test binary without checkout");
            return;
        };

        let cargo_toml =
            std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

        // RT-12a check: hogman-client-ops MUST NOT define a `dev-client` feature.
        assert!(
            !cargo_toml.contains("dev-client ="),
            "RT-12a violation: hogman-client-ops/Cargo.toml must not define a `dev-client` feature"
        );
        assert!(
            !cargo_toml.contains("test-support ="),
            "hogman-client-ops/Cargo.toml must not define a `test-support` feature"
        );

        // Normal `[dependencies]` section (before `[dev-dependencies]`) must never pull in
        // test-only or desktop/hostd/UI/server dependencies.
        let prod_toml = cargo_toml
            .split("[dev-dependencies]")
            .next()
            .unwrap_or(&cargo_toml);
        let prod_stripped: String = prod_toml
            .lines()
            .map(|l| l.split('#').next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");

        let forbidden_prod_deps = [
            "hogman-hostd",
            "hogman-acme",
            "hogman-desktop-platform",
            "hogman-host-ops",
            "hogman-darwin-proc",
            "hogman-daemon",
            "hogman-api-server",
            "hogman-send",
            "hogman-tui",
            "hogman-cli",
            "hogman-test-support",
            "cap-std",
            "instant-acme",
            "x509-parser",
            "socket2",
            "clap",
            "ratatui",
            "crossterm",
            "axum",
            "toml",
        ];
        for denied in forbidden_prod_deps {
            assert!(
                !prod_stripped.contains(&format!("{denied} "))
                    && !prod_stripped.contains(&format!("{denied}.workspace"))
                    && !prod_stripped.contains(&format!("{denied}="))
                    && !prod_stripped.contains(&format!("\"{denied}\"")),
                "mobile-clean boundary violation: hogman-client-ops [dependencies] references forbidden crate '{denied}'"
            );
        }

        // Direct workspace dependencies in Cargo.lock: strictly the 4 mobile-clean workspace
        // crates (plus dev-only `hogman-test-support`, which is verified absent from
        // `[dependencies]` above).
        graph.assert_direct_workspace_allowlist(
            "hogman-client-ops",
            &[
                "hogman-dag",
                "hogman-net",
                "hogman-client-core",
                "hogman-owner-keys",
                "hogman-test-support",
            ],
        );

        // Transitive workspace allowlist (`hogman-win-proc` is strictly Windows target-gated
        // inside `hogman-client-core`; `hogman-test-support` is `[dev-dependencies]`-only;
        // `netwatch` is the local `[patch.crates-io]` path patch inside `hogman-net`).
        graph.assert_workspace_allowlist(
            "hogman-client-ops",
            &[
                "hogman-client-ops",
                "hogman-client-core",
                "hogman-owner-keys",
                "hogman-dag",
                "hogman-net",
                "hogman-win-proc",
                "hogman-test-support",
                "netwatch",
            ],
        );

        // Direct dependencies in Cargo.lock must exclude `socket2` (pulled transitively by
        // `tokio`/`noq`/`hogman-net`) and `x509-parser`/`rcgen` (`Cargo.lock` traverses
        // `hogman-client-core`'s `[dev-dependencies] rcgen -> x509-parser`, never normal builds).
        graph.assert_forbidden_direct("hogman-client-ops", &["socket2", "x509-parser", "rcgen"]);

        // Full transitive closure in Cargo.lock must exclude all desktop/hostd/acme/UI crates.
        // (`axum` is `[dev-dependencies]`-only in `hogman-client-ops` for mock HTTP servers and
        // is verified absent from `[dependencies]` above and from all 4 normal workspace deps.)
        let forbidden_transitive = [
            "hogman-hostd",
            "hogman-acme",
            "hogman-desktop-platform",
            "hogman-host-ops",
            "hogman-darwin-proc",
            "hogman-daemon",
            "hogman-api-server",
            "hogman-send",
            "hogman-tui",
            "hogman-cli",
            "cap-std",
            "instant-acme",
            "clap",
            "ratatui",
            "crossterm",
            "toml",
        ];
        graph.assert_forbidden_transitive("hogman-client-ops", &forbidden_transitive);
        for normal_dep in [
            "hogman-dag",
            "hogman-net",
            "hogman-client-core",
            "hogman-owner-keys",
        ] {
            graph.assert_forbidden_transitive(normal_dep, &["axum"]);
        }
    }
}
