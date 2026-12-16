#!/usr/bin/env python3
"""Validate GitHub Actions workflow YAML, shell steps (bash -n), embedded Python
blocks (ast.parse), and release-gate regressions across .github/workflows/*.yml.

Prevents syntax bugs inside inline python3 -c / heredoc blocks (e.g. escaped
quotes in f-strings) and re-introduction of GitHub's flaky `gh run list
--status success` server-side index filter from reaching main.
"""

from __future__ import annotations

import ast
import fnmatch
import glob
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

GHA_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
PY_DASH_C_RE = re.compile(
    r"(?:^|[\s;|&(])python3(?:\s+-[A-Za-z]+)*\s+-c\s+'((?:[^']|'\\''|'\"'\"')*)'",
    re.MULTILINE,
)
PY_HEREDOC_RE = re.compile(
    r"python3(?:\s+-[A-Za-z]+)*\s+-\s+<<-?\s*'?([A-Za-z_][A-Za-z0-9_]*)'?[^\n]*\n(.*?)\n[ \t]*\1(?:\s|$)",
    re.DOTALL,
)
GH_STATUS_SUCCESS_RE = re.compile(r"\bgh\s+run\s+list\b[^\n]*--status(?:=|\s+)success\b")
WORKING_DOCS_PATHS_IGNORE = ["docs/ideas/**", "docs/planning/**"]
REQUIRED_CHECK_WORKFLOWS = ("e2e.yml", "security.yml", "vuln.yml")
WORKING_DOCS_SAMPLE_PATHS = (
    "docs/ideas/test.md",
    "docs/ideas/sub/test.md",
    "docs/planning/test.md",
    "docs/planning/sub/test.md",
)


def load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore

        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except ModuleNotFoundError:
        proc = subprocess.run(
            [
                "ruby",
                "-ryaml",
                "-rjson",
                "-e",
                "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))",
                str(path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"YAML parse failed for {path} (neither PyYAML nor ruby succeeded): {proc.stderr.strip()}"
            )
        data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"{path}: top-level YAML document must be a mapping")
    return data


def sanitize_gha_exprs_for_shell(script: str) -> str:
    return GHA_EXPR_RE.sub("GHA_EXPR", script)


def sanitize_gha_exprs_for_python(script: str) -> str:
    return GHA_EXPR_RE.sub("'__GHA_EXPR__'", script)


def check_shell_syntax(script: str, shell_bin: str, label: str, errors: list[str]) -> None:
    sanitized = sanitize_gha_exprs_for_shell(script)
    proc = subprocess.run(
        [shell_bin, "-n"],
        input=sanitized,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        errors.append(f"{label}: {shell_bin} -n failed:\n{proc.stderr.strip()}")


def check_embedded_python(script: str, label: str, errors: list[str]) -> None:
    for idx, match in enumerate(PY_DASH_C_RE.finditer(script), start=1):
        raw = match.group(1)
        code = raw.replace("'\\''", "'").replace("'\"'\"'", "'")
        code = textwrap.dedent(sanitize_gha_exprs_for_python(code))
        try:
            ast.parse(code, filename=f"{label}:python3-c#{idx}")
        except SyntaxError as exc:
            errors.append(
                f"{label}: python3 -c block #{idx} syntax error (line {exc.lineno}): {exc.msg}\n"
                f"  {(exc.text or '').rstrip()}"
            )

    for idx, match in enumerate(PY_HEREDOC_RE.finditer(script), start=1):
        raw = match.group(2)
        code = textwrap.dedent(sanitize_gha_exprs_for_python(raw))
        try:
            ast.parse(code, filename=f"{label}:python3-heredoc#{idx}")
        except SyntaxError as exc:
            errors.append(
                f"{label}: python3 heredoc #{idx} syntax error (line {exc.lineno}): {exc.msg}\n"
                f"  {(exc.text or '').rstrip()}"
            )


def get_on_block(data: dict):
    """Extract workflow 'on:' trigger block across PyYAML (bool True), Ruby JSON ('true'), and YAML 1.2 ('on')."""
    if "on" in data:
        return data["on"]
    if True in data:
        return data[True]
    if "true" in data:
        return data["true"]
    return None


def gha_glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a GitHub Actions path/branch glob pattern into an anchored regex."""
    pat = pattern.strip()
    if pat.startswith("./"):
        pat = pat[2:]
    out: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif pat[i : i + 3] == "/**":
            if i + 3 == n:
                out.append("(?:/.*)?")
                i += 3
            elif pat[i + 3] == "/":
                out.append("(?:/|/.+/)")
                i += 4
            else:
                out.append("/.*")
                i += 3
        elif pat[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def gha_paths_allowlist_matches(patterns: list[str], candidate: str) -> bool:
    """Evaluate an ordered GitHub Actions positive/negated glob allowlist against candidate."""
    matched = False
    for raw_pat in patterns:
        pat = raw_pat.strip()
        if not pat:
            continue
        if pat.startswith("!"):
            if gha_glob_to_regex(pat[1:]).match(candidate):
                matched = False
        else:
            if gha_glob_to_regex(pat).match(candidate):
                matched = True
    return matched


def trigger_targets_main(ev_name: str, ev_cfg) -> bool:
    """Return True if a GitHub Actions pull_request / push trigger config can match 'main'."""
    if ev_cfg is None or not isinstance(ev_cfg, dict):
        return True
    has_branches = "branches" in ev_cfg
    has_branches_ignore = "branches-ignore" in ev_cfg
    has_tags = "tags" in ev_cfg or "tags-ignore" in ev_cfg
    if ev_name == "push" and has_tags and not has_branches and not has_branches_ignore:
        return False
    if has_branches:
        branches = ev_cfg.get("branches")
        if isinstance(branches, str):
            branches = [branches]
        if not isinstance(branches, list) or not branches:
            return True
        return gha_paths_allowlist_matches(
            [b for b in branches if isinstance(b, str)], "main"
        )
    if has_branches_ignore:
        ignored = ev_cfg.get("branches-ignore")
        if isinstance(ignored, str):
            ignored = [ignored]
        if isinstance(ignored, list):
            if gha_paths_allowlist_matches(
                [b for b in ignored if isinstance(b, str)], "main"
            ):
                return False
    return True


def check_working_docs_paths_ignore(data: dict, path: Path, errors: list[str]) -> None:
    """Enforce per-file working-docs paths-ignore policy on every workflow file."""
    on_block = get_on_block(data)
    if not isinstance(on_block, dict):
        return

    for ev_name, ev_cfg in on_block.items():
        if ev_name == "schedule":
            if isinstance(ev_cfg, dict) and "paths-ignore" in ev_cfg:
                errors.append(f"{path}: 'on.schedule' must never declare 'paths-ignore'")
            elif isinstance(ev_cfg, list):
                for item in ev_cfg:
                    if isinstance(item, dict) and "paths-ignore" in item:
                        errors.append(f"{path}: 'on.schedule' must never declare 'paths-ignore'")
            continue
        if ev_name == "workflow_dispatch":
            if isinstance(ev_cfg, dict) and "paths-ignore" in ev_cfg:
                errors.append(f"{path}: 'on.workflow_dispatch' must never declare 'paths-ignore'")
            continue
        if isinstance(ev_cfg, dict) and "paths-ignore" in ev_cfg:
            if "paths" in ev_cfg:
                errors.append(f"{path}: 'on.{ev_name}' cannot combine 'paths' and 'paths-ignore'")
            pi = ev_cfg["paths-ignore"]
            if pi != WORKING_DOCS_PATHS_IGNORE:
                errors.append(
                    f"{path}: 'on.{ev_name}.paths-ignore' must equal exactly "
                    f"{WORKING_DOCS_PATHS_IGNORE!r} (got {pi!r})"
                )


def _workflow_invokes_backstop(data: dict) -> bool:
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return False
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            script = step.get("run")
            if not isinstance(script, str):
                continue
            for line in script.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "verify-working-docs-backstop.py" in stripped:
                    return True
    return False


def check_working_docs_workflow_set(parsed: dict[Path, dict], errors: list[str]) -> None:
    """When checking the real workflow set (e2e/security/vuln/release all present),
    enforce complete zero-CI coverage for working docs and release backstop wiring.
    """
    by_name: dict[str, tuple[Path, dict]] = {p.name: (p, d) for p, d in parsed.items()}
    sentinel = set(REQUIRED_CHECK_WORKFLOWS) | {"release.yml"}
    if not sentinel.issubset(by_name.keys()):
        return

    # 1. Required-check workflows MUST declare exact pull_request.paths-ignore and no pull_request.paths.
    for wf_name in REQUIRED_CHECK_WORKFLOWS:
        wf_path, wf_data = by_name[wf_name]
        on_block = get_on_block(wf_data)
        if not isinstance(on_block, dict) or not isinstance(on_block.get("pull_request"), dict):
            errors.append(
                f"{wf_path}: required-check workflow must declare 'on.pull_request' mapping with "
                f"paths-ignore == {WORKING_DOCS_PATHS_IGNORE!r}"
            )
            continue
        pr_cfg = on_block["pull_request"]
        if "paths" in pr_cfg:
            errors.append(
                f"{wf_path}: required-check workflow must not declare 'on.pull_request.paths' "
                f"(use paths-ignore == {WORKING_DOCS_PATHS_IGNORE!r})"
            )
        if "paths-ignore" not in pr_cfg:
            errors.append(
                f"{wf_path}: required-check workflow is missing 'on.pull_request.paths-ignore' "
                f"(must equal {WORKING_DOCS_PATHS_IGNORE!r})"
            )
        elif pr_cfg["paths-ignore"] != WORKING_DOCS_PATHS_IGNORE:
            # Per-file check already reports the exact mismatch; keep invariant explicit.
            pass

    # 2. Every workflow trigger targeting 'main' via pull_request / pull_request_target / push
    #    must exclude docs/ideas/** and docs/planning/** via exact paths-ignore OR non-matching paths:.
    main_events = ("pull_request", "pull_request_target", "push")
    for wf_path, wf_data in parsed.items():
        on_block = get_on_block(wf_data)
        if isinstance(on_block, str):
            if on_block in main_events:
                errors.append(
                    f"{wf_path}: unfiltered 'on: {on_block}' targets 'main' without excluding working docs"
                )
            continue
        if isinstance(on_block, list):
            for item in on_block:
                if isinstance(item, str) and item in main_events:
                    errors.append(
                        f"{wf_path}: unfiltered '{item}' in 'on' list targets 'main' without excluding working docs"
                    )
            continue
        if not isinstance(on_block, dict):
            continue

        for ev_name in main_events:
            if ev_name not in on_block:
                continue
            if wf_path.name in REQUIRED_CHECK_WORKFLOWS and ev_name == "pull_request":
                continue
            ev_cfg = on_block[ev_name]
            if not trigger_targets_main(ev_name, ev_cfg):
                continue
            if not isinstance(ev_cfg, dict):
                errors.append(
                    f"{wf_path}: 'on.{ev_name}' targets 'main' without excluding working docs "
                    f"(declare paths-ignore == {WORKING_DOCS_PATHS_IGNORE!r} or a non-working-docs 'paths' allowlist)"
                )
                continue
            has_pi = "paths-ignore" in ev_cfg
            has_p = "paths" in ev_cfg
            if has_pi and not has_p:
                continue
            if has_p and not has_pi:
                paths_val = ev_cfg["paths"]
                if isinstance(paths_val, str):
                    paths_val = [paths_val]
                if (
                    not isinstance(paths_val, list)
                    or not paths_val
                    or not all(isinstance(p, str) and p.strip() for p in paths_val)
                ):
                    errors.append(
                        f"{wf_path}: 'on.{ev_name}.paths' must be a non-empty list of path globs"
                    )
                    continue
                for sample in WORKING_DOCS_SAMPLE_PATHS:
                    if gha_paths_allowlist_matches(paths_val, sample):
                        errors.append(
                            f"{wf_path}: 'on.{ev_name}.paths' matches working-docs path {sample!r}; "
                            "working-docs changes must not trigger CI"
                        )
                        break
                continue
            if not has_pi and not has_p:
                errors.append(
                    f"{wf_path}: 'on.{ev_name}' targets 'main' with no working-docs exclusion; "
                    f"declare paths-ignore == {WORKING_DOCS_PATHS_IGNORE!r} or a 'paths' allowlist excluding "
                    "docs/ideas/** and docs/planning/**"
                )

    # 3. release.yml MUST invoke verify-working-docs-backstop.py in a run step.
    rel_path, rel_data = by_name["release.yml"]
    if not _workflow_invokes_backstop(rel_data):
        errors.append(
            f"{rel_path}: release workflow must invoke deploy/verify-working-docs-backstop.py"
        )


def branch_pattern_matches_dev(pattern: str) -> bool:
    """Return True if a GitHub Actions branch glob pattern matches 'dev'."""
    norm = pattern.strip()
    while "**" in norm:
        norm = norm.replace("**", "*")
    return fnmatch.fnmatchcase("dev", norm)


def check_no_dev_pr_trigger(data: dict, path: Path, errors: list[str]) -> None:
    """Assert no workflow triggers pull_request / pull_request_target on 'dev'."""
    on_block = get_on_block(data)
    if on_block is None:
        return

    pr_events = ("pull_request", "pull_request_target")

    if isinstance(on_block, str):
        if on_block in pr_events:
            errors.append(
                f"{path}: unfiltered 'on: {on_block}' triggers on 'dev'; "
                "restrict explicitly via 'branches' excluding 'dev'"
            )
        return

    if isinstance(on_block, list):
        for item in on_block:
            if isinstance(item, str) and item in pr_events:
                errors.append(
                    f"{path}: unfiltered '{item}' in 'on' list triggers on 'dev'; "
                    "restrict explicitly via 'branches' excluding 'dev'"
                )
        return

    if not isinstance(on_block, dict):
        errors.append(f"{path}: invalid 'on' trigger block (expected string, list, or mapping)")
        return

    for ev_name in pr_events:
        if ev_name not in on_block:
            continue
        ev_cfg = on_block[ev_name]
        if ev_cfg is None:
            errors.append(
                f"{path}: unfiltered 'on.{ev_name}' with no 'branches' restriction triggers on 'dev'"
            )
            continue
        if not isinstance(ev_cfg, dict):
            errors.append(f"{path}: invalid 'on.{ev_name}' configuration (expected mapping)")
            continue
        branches = ev_cfg.get("branches")
        if isinstance(branches, str):
            branches = [branches]
        if not isinstance(branches, list) or not branches:
            errors.append(
                f"{path}: 'on.{ev_name}' must declare an explicit non-empty 'branches' allowlist "
                "so it cannot trigger on 'dev'"
            )
            continue
        has_positive = False
        for raw_pat in branches:
            if not isinstance(raw_pat, str) or not raw_pat.strip():
                errors.append(f"{path}: 'on.{ev_name}.branches' contains invalid pattern {raw_pat!r}")
                continue
            pat = raw_pat.strip()
            if pat.startswith("!"):
                continue
            has_positive = True
            if branch_pattern_matches_dev(pat):
                errors.append(
                    f"{path}: 'on.{ev_name}.branches' pattern {raw_pat!r} matches 'dev'; "
                    "PR workflows must not trigger on 'dev'"
                )
        if not has_positive:
            errors.append(
                f"{path}: 'on.{ev_name}.branches' must include at least one positive branch pattern excluding 'dev'"
            )


def check_workflow_file(
    path: Path,
    errors: list[str],
    parsed: dict[Path, dict] | None = None,
) -> int:
    data = load_yaml(path)
    if parsed is not None:
        parsed[path] = data
    check_no_dev_pr_trigger(data, path, errors)
    check_working_docs_paths_ignore(data, path, errors)
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        errors.append(f"{path}: missing 'jobs' mapping")
        return 0

    default_shell = ""
    defaults = data.get("defaults")
    if isinstance(defaults, dict) and isinstance(defaults.get("run"), dict):
        default_shell = str(defaults["run"].get("shell") or "")

    checked_steps = 0
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_shell = default_shell
        jdef = job.get("defaults")
        if isinstance(jdef, dict) and isinstance(jdef.get("run"), dict):
            job_shell = str(jdef["run"].get("shell") or job_shell)

        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step_idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict) or "run" not in step:
                continue
            script = step.get("run")
            if not isinstance(script, str):
                continue
            checked_steps += 1
            step_name = step.get("name") or f"step#{step_idx}"
            label = f"{path} [{job_id} / {step_name}]"
            shell = str(step.get("shell") or job_shell or "bash").strip()
            shell_tok = shell.split()[0] if shell else "bash"

            if GH_STATUS_SUCCESS_RE.search(script):
                errors.append(
                    f"{label}: avoid 'gh run list --status success' (GitHub API index bug); "
                    "filter .status == \"completed\" and .conclusion == \"success\" client-side in jq"
                )

            if shell_tok == "python":
                try:
                    ast.parse(sanitize_gha_exprs_for_python(script), filename=label)
                except SyntaxError as exc:
                    errors.append(f"{label}: python step syntax error (line {exc.lineno}): {exc.msg}")
            elif shell_tok in ("bash", "sh"):
                check_shell_syntax(script, shell_tok, label, errors)
                check_embedded_python(script, label, errors)
    return checked_steps


def collect_paths(args: list[str]) -> list[Path]:
    targets = args or [".github/workflows"]
    out: list[Path] = []
    for raw in targets:
        p = Path(raw)
        if p.is_dir():
            for name in sorted(os.listdir(p)):
                if name.endswith((".yml", ".yaml")):
                    out.append(p / name)
        elif p.is_file():
            out.append(p)
        else:
            matches = sorted(glob.glob(raw))
            for m in matches:
                mp = Path(m)
                if mp.is_file():
                    out.append(mp)
    return out


def main(argv: list[str]) -> int:
    files = collect_paths(argv)
    if not files:
        print("check-workflows: no workflow files found", file=sys.stderr)
        return 1

    errors: list[str] = []
    parsed: dict[Path, dict] = {}
    total_steps = 0
    for path in files:
        try:
            total_steps += check_workflow_file(path, errors, parsed)
        except Exception as exc:
            errors.append(f"{path}: {exc}")

    check_working_docs_workflow_set(parsed, errors)

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"OK: validated {len(files)} workflow file(s) ({total_steps} run step(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
