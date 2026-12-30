#!/usr/bin/env python3
"""Unit tests for deploy/affected-crates.py (RT-5, RT-12a, RT-13a)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent / "affected-crates.py"
SPEC = importlib.util.spec_from_file_location("affected_crates", MODULE_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class AffectedCratesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir_to_name = {
            "crates/hogman-dag": "hogman-dag",
            "crates/hogman-net": "hogman-net",
            "crates/hogman-acme": "hogman-acme",
            "crates/hogman-hostd": "hogman-hostd",
            "crates/hogman-mobile": "hogman-mobile",
            "crates/hogman-cli": "hogman-cli",
        }
        self.rev_deps = {
            "hogman-dag": {"hogman-net", "hogman-acme", "hogman-hostd", "hogman-mobile", "hogman-cli"},
            "hogman-net": {"hogman-hostd", "hogman-mobile", "hogman-cli"},
            "hogman-acme": {"hogman-hostd", "hogman-cli"},
            "hogman-hostd": {"hogman-cli"},
            "hogman-mobile": set(),
            "hogman-cli": set(),
        }
        self.all_crates = sorted(self.dir_to_name.values())

    def test_docs_only_allowlist(self) -> None:
        res = MOD.select_affected_crates(
            ["docs/planning/plan.md", "README.md", "changelog.d/foo.added.md"],
            self.dir_to_name,
            self.rev_deps,
            self.all_crates,
        )
        self.assertEqual(res["mode"], "none")
        self.assertEqual(res["crates"], [])

    def test_markdown_inside_crate_is_not_docs_only(self) -> None:
        res = MOD.select_affected_crates(
            ["crates/hogman-mobile/README.md"],
            self.dir_to_name,
            self.rev_deps,
            self.all_crates,
        )
        self.assertEqual(res["mode"], "packages")
        self.assertEqual(res["crates"], ["hogman-mobile"])

    def test_leaf_crate_change_only_selects_leaf(self) -> None:
        res = MOD.select_affected_crates(
            ["crates/hogman-mobile/src/lib.rs"],
            self.dir_to_name,
            self.rev_deps,
            self.all_crates,
        )
        self.assertEqual(res["mode"], "packages")
        self.assertEqual(res["crates"], ["hogman-mobile"])

    def test_mid_layer_walks_reverse_deps(self) -> None:
        res = MOD.select_affected_crates(
            ["crates/hogman-acme/src/lib.rs"],
            self.dir_to_name,
            self.rev_deps,
            self.all_crates,
        )
        self.assertEqual(res["mode"], "packages")
        self.assertEqual(res["crates"], ["hogman-acme", "hogman-cli", "hogman-hostd"])

    def test_root_dag_change_selects_workspace(self) -> None:
        res = MOD.select_affected_crates(
            ["crates/hogman-dag/src/lib.rs"],
            self.dir_to_name,
            self.rev_deps,
            self.all_crates,
        )
        self.assertEqual(res["mode"], "workspace")
        self.assertEqual(res["crates"], self.all_crates)

    def test_global_non_crate_paths_fail_closed_to_workspace(self) -> None:
        for path in (
            "Cargo.toml",
            "Cargo.lock",
            "deny.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "deploy/affected-crates.py",
            ".github/workflows/ci.yml",
            "crates/patches/netwatch/src/udp.rs",
        ):
            res = MOD.select_affected_crates(
                [path], self.dir_to_name, self.rev_deps, self.all_crates
            )
            self.assertEqual(res["mode"], "workspace", f"expected workspace for {path}")

    def test_empty_changed_files_fails_closed_to_workspace(self) -> None:
        res = MOD.select_affected_crates(
            [], self.dir_to_name, self.rev_deps, self.all_crates
        )
        self.assertEqual(res["mode"], "workspace")

    def test_dev_dependency_edge_included_in_reverse_walk(self) -> None:
        meta = {
            "workspace_members": ["a", "b"],
            "packages": [
                {
                    "id": "a",
                    "name": "crate-a",
                    "manifest_path": "/repo/crates/crate-a/Cargo.toml",
                    "dependencies": [],
                },
                {
                    "id": "b",
                    "name": "crate-b",
                    "manifest_path": "/repo/crates/crate-b/Cargo.toml",
                    "dependencies": [{"name": "crate-a", "kind": "dev"}],
                },
            ],
        }
        dir_map, rev_deps, all_crates = MOD.extract_workspace_graph(meta, Path("/repo"))
        res = MOD.select_affected_crates(["crates/crate-a/src/lib.rs"], dir_map, rev_deps, all_crates)
        self.assertEqual(res["crates"], ["crate-a", "crate-b"])

    def test_dev_client_isolation_guard_catches_leaks(self) -> None:
        clean_meta = {
            "workspace_members": ["core", "cli"],
            "packages": [
                {
                    "id": "core",
                    "name": "hogman-client-core",
                    "dependencies": [],
                    "features": {"dev-client": []},
                },
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [{"name": "hogman-client-core", "kind": None, "features": []}],
                    "features": {"dev-client": ["hogman-client-core/dev-client"]},
                },
            ],
        }
        self.assertEqual(MOD.check_dev_client_isolation(clean_meta), [])

        leaked_dep = {
            "workspace_members": ["core", "tui"],
            "packages": [
                {
                    "id": "core",
                    "name": "hogman-client-core",
                    "dependencies": [],
                    "features": {"dev-client": []},
                },
                {
                    "id": "tui",
                    "name": "hogman-tui",
                    "dependencies": [
                        {"name": "hogman-client-core", "kind": None, "features": ["dev-client"]}
                    ],
                    "features": {},
                },
            ],
        }
        self.assertEqual(len(MOD.check_dev_client_isolation(leaked_dep)), 1)

        leaked_feat = {
            "workspace_members": ["core", "tui"],
            "packages": [
                {
                    "id": "core",
                    "name": "hogman-client-core",
                    "dependencies": [],
                    "features": {"dev-client": []},
                },
                {
                    "id": "tui",
                    "name": "hogman-tui",
                    "dependencies": [],
                    "features": {"default": ["hogman-client-core/dev-client"]},
                },
            ],
        }
        self.assertGreaterEqual(len(MOD.check_dev_client_isolation(leaked_feat)), 1)

        default_core = {
            "workspace_members": ["core"],
            "packages": [
                {
                    "id": "core",
                    "name": "hogman-client-core",
                    "dependencies": [],
                    "features": {"default": ["dev-client"], "dev-client": []},
                },
            ],
        }
        self.assertEqual(len(MOD.check_dev_client_isolation(default_core)), 1)

        default_cli = {
            "workspace_members": ["cli"],
            "packages": [
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [],
                    "features": {"default": ["indirect"], "indirect": ["dev-client"], "dev-client": []},
                },
            ],
        }
        self.assertEqual(len(MOD.check_dev_client_isolation(default_cli)), 2)

    def test_dot_slash_prefix_does_not_corrupt_dotfiles(self) -> None:
        self.assertEqual(MOD._strip_dot_slash("./crates/hogman-cli/src/lib.rs"), "crates/hogman-cli/src/lib.rs")
        self.assertEqual(MOD._strip_dot_slash(".github/workflows/ci.yml"), ".github/workflows/ci.yml")
        res = MOD.select_affected_crates(
            [".github/workflows/ci.yml"], self.dir_to_name, self.rev_deps, self.all_crates
        )
        self.assertEqual(res["mode"], "workspace")

    def test_test_support_dev_dependencies_only_guard(self) -> None:
        # Clean: test-support and hogman-test-support strictly in dev-dependencies.
        clean = {
            "workspace_members": ["ops", "daemon", "ts", "cli"],
            "packages": [
                {"id": "ops", "name": "hogman-client-ops", "dependencies": [], "features": {"test-support": []}},
                {"id": "daemon", "name": "hogman-daemon", "dependencies": [], "features": {"test-support": []}},
                {"id": "ts", "name": "hogman-test-support", "dependencies": [], "features": {}},
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [
                        {"name": "hogman-client-ops", "kind": None, "features": []},
                        {"name": "hogman-daemon", "kind": None, "features": []},
                        {"name": "hogman-client-ops", "kind": "dev", "features": ["test-support"]},
                        {"name": "hogman-daemon", "kind": "dev", "features": ["test-support"]},
                        {"name": "hogman-test-support", "kind": "dev", "features": []},
                    ],
                    "features": {},
                },
            ],
        }
        self.assertEqual(MOD.check_dev_client_isolation(clean), [])

        # Violation 1: normal dep enables hogman-daemon/test-support.
        bad_normal = {
            "workspace_members": ["daemon", "cli"],
            "packages": [
                {"id": "daemon", "name": "hogman-daemon", "dependencies": [], "features": {"test-support": []}},
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [{"name": "hogman-daemon", "kind": None, "features": ["test-support"]}],
                    "features": {},
                },
            ],
        }
        self.assertEqual(len(MOD.check_dev_client_isolation(bad_normal)), 1)

        # Violation 2: normal dep on hogman-test-support.
        bad_ts_crate = {
            "workspace_members": ["ts", "cli"],
            "packages": [
                {"id": "ts", "name": "hogman-test-support", "dependencies": [], "features": {}},
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [{"name": "hogman-test-support", "kind": None, "features": []}],
                    "features": {},
                },
            ],
        }
        self.assertEqual(len(MOD.check_dev_client_isolation(bad_ts_crate)), 1)

        # Violation 3: default feature transitively enables test-support.
        bad_default = {
            "workspace_members": ["ops"],
            "packages": [
                {
                    "id": "ops",
                    "name": "hogman-client-ops",
                    "dependencies": [],
                    "features": {"default": ["test-support"], "test-support": []},
                },
            ],
        }
        self.assertEqual(len(MOD.check_dev_client_isolation(bad_default)), 1)

        # Violation 4: feature forwards hogman-client-ops/test-support.
        bad_forward = {
            "workspace_members": ["ops", "cli"],
            "packages": [
                {"id": "ops", "name": "hogman-client-ops", "dependencies": [], "features": {"test-support": []}},
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [],
                    "features": {"extra": ["hogman-client-ops/test-support"]},
                },
            ],
        }
        self.assertGreaterEqual(len(MOD.check_dev_client_isolation(bad_forward)), 1)

    def test_alias_feature_closure_catches_indirect_test_support_and_dev_client(self) -> None:
        # I-171 case 1: hogman-daemon alias xyz -> test-support enabled by normal dep.
        alias_ts = {
            "workspace_members": ["daemon", "cli"],
            "packages": [
                {
                    "id": "daemon",
                    "name": "hogman-daemon",
                    "dependencies": [],
                    "features": {"xyz": ["test-support"], "test-support": []},
                },
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [{"name": "hogman-daemon", "kind": None, "features": ["xyz"]}],
                    "features": {},
                },
            ],
        }
        self.assertGreaterEqual(len(MOD.check_dev_client_isolation(alias_ts)), 1)

        # I-171 case 2: hogman-client-core multi-hop alias a -> b -> dev-client.
        alias_dc = {
            "workspace_members": ["core", "cli"],
            "packages": [
                {
                    "id": "core",
                    "name": "hogman-client-core",
                    "dependencies": [],
                    "features": {"a": ["b"], "b": ["dev-client"], "dev-client": []},
                },
                {
                    "id": "cli",
                    "name": "hogman-cli",
                    "dependencies": [{"name": "hogman-client-core", "kind": None, "features": ["a"]}],
                    "features": {},
                },
            ],
        }
        self.assertGreaterEqual(len(MOD.check_dev_client_isolation(alias_dc)), 1)


if __name__ == "__main__":
    unittest.main()
