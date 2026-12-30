#!/usr/bin/env python3
"""Unit and temp-repo integration tests for deploy/check-diff-guards.py.

Python 3.9+ compatible, stdlib-only.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent
SCRIPT_PATH = DEPLOY_DIR / "check-diff-guards.py"


def _load_guard_module():
    spec = importlib.util.spec_from_file_location("check_diff_guards", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load_guard_module()


def _make_diff_file(path: str, added=(), removed=()):
    df = guard.DiffFile(path)
    df.added = list(added)
    df.removed = list(removed)
    return df


class TestIntegrityGuardTests(unittest.TestCase):
    def test_deleted_rust_test_emits_informational_note_and_passes(self):
        files = {
            "crates/hogman-dag/src/lib.rs": _make_diff_file(
                "crates/hogman-dag/src/lib.rs",
                removed=[(42, "    #[test]")],
            )
        }
        errors, notes = guard.check_diff_files(files)
        self.assertEqual(errors, [])
        self.assertTrue(
            any("test-integrity: net -1" in n and "42" in n for n in notes)
        )

    def test_deleted_tokio_test_emits_informational_note_and_passes(self):
        files = {
            "crates/hogman-net/src/lib.rs": _make_diff_file(
                "crates/hogman-net/src/lib.rs",
                removed=[(15, '    #[tokio::test(flavor = "multi_thread")]')],
            )
        }
        errors, notes = guard.check_diff_files(files)
        self.assertEqual(errors, [])
        self.assertTrue(
            any("test-integrity: net -1" in n and "15" in n for n in notes)
        )

    def test_all_findings_printed_without_truncation_d56(self):
        removed = [(i * 10, "#[test]") for i in range(1, 16)]
        added_ign = [(i * 10 + 1, "#[ignore]") for i in range(1, 16)]
        files = {
            "crates/hogman-dag/src/many.rs": _make_diff_file(
                "crates/hogman-dag/src/many.rs",
                added=added_ign,
                removed=removed,
            )
        }
        errors, notes = guard.check_diff_files(files)
        joined_errors = "\n".join(errors)
        joined_notes = "\n".join(notes)
        self.assertNotIn("more)", joined_errors)
        self.assertNotIn("more)", joined_notes)
        for i in range(1, 16):
            self.assertIn(f"crates/hogman-dag/src/many.rs:{i * 10}", joined_notes)
            self.assertIn(f"crates/hogman-dag/src/many.rs:{i * 10 + 1}", joined_errors)

    def test_pure_move_across_files_passes(self):
        files = {
            "crates/hogman-cli/tests/old.rs": _make_diff_file(
                "crates/hogman-cli/tests/old.rs",
                removed=[(10, "#[test]"), (30, "#[tokio::test]")],
            ),
            "crates/hogman-cli/tests/new.rs": _make_diff_file(
                "crates/hogman-cli/tests/new.rs",
                added=[(5, "#[test]"), (20, "#[tokio::test]")],
            ),
        }
        errors, notes = guard.check_diff_files(files)
        self.assertEqual(errors, [])
        self.assertTrue(any("pure move/refactor OK" in n for n in notes))

    def test_switching_test_to_tokio_test_passes(self):
        files = {
            "crates/hogman-cli/src/foo.rs": _make_diff_file(
                "crates/hogman-cli/src/foo.rs",
                removed=[(12, "    #[test]")],
                added=[(12, "    #[tokio::test]")],
            )
        }
        errors, _ = guard.check_diff_files(files)
        self.assertEqual(errors, [])

    def test_newly_added_ignore_fails(self):
        files = {
            "crates/hogman-cli/tests/flaky.rs": _make_diff_file(
                "crates/hogman-cli/tests/flaky.rs",
                added=[(88, '    #[ignore = "temporarily broken"]')],
            )
        }
        errors, _ = guard.check_diff_files(files)
        self.assertTrue(any("#[ignore]" in e and "88" in e for e in errors))

    def test_pure_move_of_existing_ignore_passes(self):
        files = {
            "crates/hogman-cli/tests/a.rs": _make_diff_file(
                "crates/hogman-cli/tests/a.rs",
                removed=[(10, "#[test]"), (11, "#[ignore]")],
            ),
            "crates/hogman-cli/tests/b.rs": _make_diff_file(
                "crates/hogman-cli/tests/b.rs",
                added=[(1, "#[test]"), (2, "#[ignore]")],
            ),
        }
        errors, _ = guard.check_diff_files(files)
        self.assertEqual(errors, [])

    def test_waiver_requires_reason_and_never_waives_secrets(self):
        files = {
            "crates/hogman-dag/src/lib.rs": _make_diff_file(
                "crates/hogman-dag/src/lib.rs",
                added=[(10, "#[ignore]")],
            )
        }
        errs_no_reason, _ = guard.check_diff_files(
            files, allow_test_removal=True, waiver_reason=""
        )
        self.assertTrue(errs_no_reason)

        errs_ok, notes = guard.check_diff_files(
            files,
            allow_test_removal=True,
            waiver_reason="temporarily ignored per swinherd review #999",
        )
        self.assertEqual(errs_ok, [])
        self.assertTrue(any("WAIVED test-integrity" in n for n in notes))

        # Waiver must NOT suppress secret findings.
        secret_tok = "ghp" + "_" + "A1B2C3D4E5F6G7H8I9J0"
        files_with_secret = {
            "crates/hogman-dag/src/lib.rs": _make_diff_file(
                "crates/hogman-dag/src/lib.rs",
                added=[(10, "#[ignore]"), (12, f'let tok = "{secret_tok}";')],
            )
        }
        errs_secret, _ = guard.check_diff_files(
            files_with_secret,
            allow_test_removal=True,
            waiver_reason="approved by swinherd",
        )
        self.assertTrue(any("[secret:github-classic-pat]" in e for e in errs_secret))
        # Secret value itself must be redacted from error output.
        self.assertFalse(any(secret_tok in e for e in errs_secret))


class PrivacyAndSecretGuardTests(unittest.TestCase):
    def test_privacy_patterns_catch_forbidden_strings(self):
        cases = [
            ("macos-home-path", "path = /" + "Users" + "/alice/work"),
            ("windows-home-path", "C:\\" + "Users" + "\\bob\\repo"),
            ("linux-home-path", "dir=/" + "home" + "/charlie/src"),
            ("private-overlay-domain", "host = mybox." + "ts" + ".net"),
            ("cgnat-overlay-ip", "endpoint = 100." + "64.12.34:8080"),
            ("cgnat-overlay-ip", "endpoint = 100." + "127.0.1:443"),
        ]
        for expected_rule, line in cases:
            with self.subTest(rule=expected_rule, line=line):
                files = {"docs/note.md": _make_diff_file("docs/note.md", added=[(3, line)])}
                errors, _ = guard.check_diff_files(files)
                self.assertTrue(
                    any(f"[privacy:{expected_rule}]" in e for e in errors),
                    f"expected {expected_rule} for {line!r}, got {errors}",
                )

    def test_privacy_no_false_positives_on_safe_inputs(self):
        safe_lines = [
            'PathBuf::from("/srv/' + 'home/.hogman")',
            "https://app--pen.p.hogpen.network/" + "home/dashboard",
            "ip = 100.63.255.254",
            "ip = 100.128.0.1",
            "ip = 127.0.0.1",
            "host = relay.example.net",
            "repo = galderwood/hogman",
        ]
        files = {
            "crates/hogman-cli/src/lib.rs": _make_diff_file(
                "crates/hogman-cli/src/lib.rs",
                added=[(i + 1, line) for i, line in enumerate(safe_lines)],
            )
        }
        errors, _ = guard.check_diff_files(files)
        self.assertEqual(errors, [])

    def test_extra_privacy_patterns_and_invalid_regex_fail_closed(self):
        rules = guard.compile_extra_privacy_patterns(
            "# comment\n\n\\bsecret-codename-42\\b\n", "test-source"
        )
        files = {
            "docs/note.md": _make_diff_file(
                "docs/note.md", added=[(4, "mentions Secret-Codename-42 here")]
            )
        }
        errors, _ = guard.check_diff_files(files, extra_privacy_rules=rules)
        self.assertTrue(any("[privacy:extra:test-source:3]" in e for e in errors))

        with self.assertRaises(RuntimeError):
            guard.compile_extra_privacy_patterns("[unclosed-regex", "bad-source")

    def test_secret_patterns_catch_all_required_types(self):
        cases = [
            ("age-secret-key", "AGE-SECRET-" + "KEY-1ABCDEF1234567890"),
            ("private-key-pem", "-----BEGIN PRIVATE " + "KEY-----"),
            ("private-key-pem", "-----BEGIN OPENSSH PRIVATE " + "KEY-----"),
            ("private-key-pem", "-----BEGIN EC PRIVATE " + "KEY-----"),
            ("private-key-pem", "-----BEGIN RSA PRIVATE " + "KEY-----"),
            ("github-classic-pat", "ghp" + "_" + "0123456789abcdefghij"),
            ("github-oauth-token", "gho" + "_" + "0123456789abcdefghij"),
            ("github-fine-grained-pat", "github_pat" + "_11ABCDEF_0123456789"),
            ("stripe-live-secret", "sk_live" + "_" + "51AbCdEfGhIjKlMnOpQr"),
            ("webhook-signing-secret", "whsec" + "_" + "0123456789abcdefghij"),
            ("hogman-secret-key", "hskey" + "-" + "0123456789abcdef"),
            ("aws-access-key-id", "AKIA" + "0123456789ABCDEF"),
            ("slack-token", "xox" + "b-1234567890-abcdef123456"),
            ("slack-token", "xox" + "p-1234567890-abcdef123456"),
        ]
        for expected_rule, secret in cases:
            with self.subTest(rule=expected_rule):
                files = {"src/cfg.txt": _make_diff_file("src/cfg.txt", added=[(7, secret)])}
                errors, _ = guard.check_diff_files(files)
                self.assertTrue(
                    any(f"[secret:{expected_rule}]" in e for e in errors),
                    f"expected {expected_rule}, got {errors}",
                )
                self.assertFalse(any(secret in e for e in errors))


class GitIntegrationTests(unittest.TestCase):
    def _git(self, cwd: Path, *args: str) -> None:
        env = dict(os.environ)
        env["GIT_AUTHOR_NAME"] = "tester"
        env["GIT_AUTHOR_EMAIL"] = "tester@example.com"
        env["GIT_COMMITTER_NAME"] = "tester"
        env["GIT_COMMITTER_EMAIL"] = "tester@example.com"
        proc = subprocess.run(
            ["git", "-C", str(cwd)] + list(args),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            self.fail(f"git {args} failed: {proc.stderr}")

    def _run_main(self, *argv: str):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = guard.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_end_to_end_temp_repo_catches_sed_deletion_and_allows_pure_move(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init", "-b", "dev")
            rs_a = repo / "a.rs"
            rs_a.write_text("#[test]\nfn keeps_invariant() {}\n", encoding="utf-8")
            self._git(repo, "add", "a.rs")
            self._git(repo, "commit", "-m", "init")

            # Clean repo passes.
            rc, out, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 0, err)

            # Removing #[test] emits a non-blocking informational note.
            rs_a.write_text("fn keeps_invariant() {}\n", encoding="utf-8")
            rc, out, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 0, err)
            self.assertIn("test-integrity: net -1", out)

            # Adding #[ignore] fails closed.
            rs_a.write_text("#[test]\n#[ignore]\nfn keeps_invariant() {}\n", encoding="utf-8")
            rc, out, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 1)
            self.assertIn("[test-integrity]", err)

            # Pure move into a new untracked file restores net count -> passes!
            rs_a.write_text("fn keeps_invariant() {}\n", encoding="utf-8")
            rs_b = repo / "b.rs"
            rs_b.write_text("#[test]\nfn keeps_invariant() {}\n", encoding="utf-8")
            rc, out, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 0, err)
            self.assertIn("pure move/refactor OK", out)

            # Adding a privacy violation to an untracked file fails.
            bad_doc = repo / "notes.md"
            bad_doc.write_text("my laptop: /" + "Users" + "/alice/dev\n", encoding="utf-8")
            rc, out, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 1)
            self.assertIn("[privacy:macos-home-path]", err)

    def test_untracked_unscannable_files_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init", "-b", "dev")
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            self._git(repo, "add", "README.md")
            self._git(repo, "commit", "-m", "init")

            # 1. Untracked file > 5 MiB must fail closed.
            big_file = repo / "oversized.txt"
            big_file.write_bytes(b"A" * (guard.MAX_UNTRACKED_BYTES + 1))
            rc, _, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertNotEqual(rc, 0)
            self.assertIn("[unscannable] oversized.txt", err)
            big_file.unlink()

            # 2. Untracked symlink must fail closed.
            link_path = repo / "sneaky-link"
            os.symlink(repo / "README.md", link_path)
            rc, _, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertNotEqual(rc, 0)
            self.assertIn("[unscannable] sneaky-link", err)
            link_path.unlink()

            # 3. Untracked binary file (NUL byte) must fail closed.
            bin_file = repo / "payload.bin"
            bin_file.write_bytes(b"prefix\x00secret")
            rc, _, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertNotEqual(rc, 0)
            self.assertIn("[unscannable] payload.bin", err)
            bin_file.unlink()

            # Once removed, clean repo passes again.
            rc, _, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 0, err)

    def test_local_extra_privacy_patterns_file_and_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init", "-b", "dev")
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            self._git(repo, "add", "README.md")
            self._git(repo, "commit", "-m", "init")

            # Untracked local .git/info/privacy-extra-patterns catches custom term.
            extra_file = repo / ".git" / "info" / "privacy-extra-patterns"
            extra_file.write_text("# local only\n\\bprivate-lab-99\\b\n", encoding="utf-8")
            note = repo / "note.md"
            note.write_text("deploy to private-lab-99\n", encoding="utf-8")
            rc, _, err = self._run_main("--repo-root", str(repo), "--base", "dev")
            self.assertEqual(rc, 1)
            self.assertIn("[privacy:extra:.git/info/privacy-extra-patterns:2]", err)
            extra_file.unlink()

            # Env var HOGMAN_PRIVACY_EXTRA_PATTERNS also catches custom term.
            prev_env = os.environ.get(guard.EXTRA_PRIVACY_ENV)
            try:
                os.environ[guard.EXTRA_PRIVACY_ENV] = r"\bprivate-lab-99\b"
                rc, _, err = self._run_main("--repo-root", str(repo), "--base", "dev")
                self.assertEqual(rc, 1)
                self.assertIn(f"[privacy:extra:{guard.EXTRA_PRIVACY_ENV}:1]", err)
            finally:
                if prev_env is None:
                    os.environ.pop(guard.EXTRA_PRIVACY_ENV, None)
                else:
                    os.environ[guard.EXTRA_PRIVACY_ENV] = prev_env

    def test_current_repo_has_zero_false_positives(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT_PATH), "--repo-root", str(REPO_ROOT)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"diff-guards failed on current repo:\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )


class NetwatchPatchIntegrityTests(unittest.TestCase):
    def _build_synthetic_crate(self, crate_path: Path, files: dict[str, bytes]) -> str:
        crate_path.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(crate_path, "w:gz") as tf:
            for rel, data in sorted(files.items()):
                info = tarfile.TarInfo(name=f"{guard.NETWATCH_CRATE_PREFIX}{rel}")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return hashlib.sha256(crate_path.read_bytes()).hexdigest()

    def test_real_repo_netwatch_patch_passes_offline_and_with_cached_crate(self):
        with tempfile.TemporaryDirectory() as empty_cargo:
            errs, notes = guard.check_netwatch_patch_integrity(
                REPO_ROOT, cargo_home=Path(empty_cargo)
            )
            self.assertEqual(errs, [], f"offline netwatch check failed: {errs}")
            self.assertTrue(
                any("verified" in n and "offline" in n for n in notes),
                f"expected offline verification note, got {notes}",
            )

        # Also check with default environment cargo_home (exercises cached .crate if present).
        errs, notes = guard.check_netwatch_patch_integrity(REPO_ROOT)
        self.assertEqual(errs, [], f"default cargo_home netwatch check failed: {errs}")
        self.assertTrue(notes)

    def test_unreviewed_edit_extra_file_and_symlink_fail_offline_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            dst = repo / guard.NETWATCH_PATCH_RELPATH
            shutil.copytree(REPO_ROOT / guard.NETWATCH_PATCH_RELPATH, dst)
            empty_cargo = repo / "empty-cargo"
            empty_cargo.mkdir()

            # Unmodified copy passes offline.
            errs, _ = guard.check_netwatch_patch_integrity(repo, cargo_home=empty_cargo)
            self.assertEqual(errs, [])

            # 1. Accidental edit to a patched or unpatched file fails immediately.
            lib_rs = dst / "src" / "lib.rs"
            orig_lib = lib_rs.read_bytes()
            lib_rs.write_bytes(orig_lib + b"\n// unreviewed hunk\n")
            errs, _ = guard.check_netwatch_patch_integrity(repo, cargo_home=empty_cargo)
            self.assertTrue(
                any("[netwatch-patch]" in e and "src/lib.rs" in e and "SHA-256 mismatch" in e for e in errs),
                f"expected SHA-256 mismatch for src/lib.rs, got {errs}",
            )
            lib_rs.write_bytes(orig_lib)

            # 2. Unexpected extra file fails immediately.
            extra = dst / "src" / "extra.rs"
            extra.write_text("// extra\n", encoding="utf-8")
            errs, _ = guard.check_netwatch_patch_integrity(repo, cargo_home=empty_cargo)
            self.assertTrue(
                any("unpinned extra file" in e and "src/extra.rs" in e for e in errs),
                f"expected extra file failure, got {errs}",
            )
            extra.unlink()

            # 3. Symlink inside patch tree fails closed.
            sym = dst / "src" / "sneaky.rs"
            os.symlink(lib_rs, sym)
            errs, _ = guard.check_netwatch_patch_integrity(repo, cargo_home=empty_cargo)
            self.assertTrue(
                any("symlink file forbidden" in e and "src/sneaky.rs" in e for e in errs),
                f"expected symlink failure, got {errs}",
            )
            sym.unlink()

    def test_cached_crate_delta_verification_catches_tampered_crate_and_undocumented_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            patch_dir = repo / guard.NETWATCH_PATCH_RELPATH
            (patch_dir / "src").mkdir(parents=True)

            upstream_files = {
                "Cargo.toml": b"[package]\nname = \"netwatch\"\n",
                "src/lib.rs": b"pub fn untouched() {}\n",
                "src/udp.rs": b"pub fn poll_send() { /* upstream */ }\n",
                ".cargo_vcs_info.json": b"{}\n",
            }
            local_files = {
                "Cargo.toml": b"[package]\nname = \"netwatch\"\n# macos fast-apple-datapath\n",
                "PATCH.md": b"# Patch notes\n",
                "src/lib.rs": b"pub fn untouched() {}\n",
                "src/udp.rs": b"pub fn poll_send() { /* patched */ }\n",
            }
            manifest = {}
            for rel, data in local_files.items():
                p = patch_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                manifest[rel] = hashlib.sha256(data).hexdigest()

            cargo_home = root / "cargo_home"
            crate_path = (
                cargo_home
                / "registry"
                / "cache"
                / "index.crates.io-test"
                / guard.NETWATCH_CRATE_FILENAME
            )
            crate_sha = self._build_synthetic_crate(crate_path, upstream_files)

            # Matching cached crate with only Cargo.toml + src/udp.rs modified passes!
            errs, notes = guard.check_netwatch_patch_integrity(
                repo,
                cargo_home=cargo_home,
                manifest=manifest,
                expected_crate_sha256=crate_sha,
            )
            self.assertEqual(errs, [], f"expected pass, got {errs}")
            self.assertTrue(any("delta strictly matches" in n for n in notes))

            # Tampered cached crate checksum fails closed!
            errs, _ = guard.check_netwatch_patch_integrity(
                repo,
                cargo_home=cargo_home,
                manifest=manifest,
                expected_crate_sha256="0" * 64,
            )
            self.assertTrue(any("SHA-256 mismatch" in e for e in errs), f"got {errs}")

            # Undocumented third modified file (src/lib.rs) fails upstream delta check even if
            # the offline manifest were updated without updating PATCH.md allowlist!
            modified_lib = b"pub fn touched_without_doc() {}\n"
            (patch_dir / "src" / "lib.rs").write_bytes(modified_lib)
            manifest["src/lib.rs"] = hashlib.sha256(modified_lib).hexdigest()
            errs, _ = guard.check_netwatch_patch_integrity(
                repo,
                cargo_home=cargo_home,
                manifest=manifest,
                expected_crate_sha256=crate_sha,
            )
            self.assertTrue(
                any("do not match PATCH.md allowlist" in e and "src/lib.rs" in e for e in errs),
                f"expected PATCH.md allowlist mismatch, got {errs}",
            )


if __name__ == "__main__":
    unittest.main()
