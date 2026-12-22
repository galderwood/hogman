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
REQUIRED_CHECK_WORKFLOWS = ("ci.yml", "security.yml")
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


def check_no_paths_ignore_on_required_workflows(data: dict, path: Path, errors: list[str]) -> None:
    """Ensure required-check workflows never bypass CI via pull_request.paths-ignore."""
    if path.name not in REQUIRED_CHECK_WORKFLOWS:
        return
    on_block = get_on_block(data)
    if not isinstance(on_block, dict):
        return
    pr_cfg = on_block.get("pull_request")
    if isinstance(pr_cfg, dict) and ("paths-ignore" in pr_cfg or "paths" in pr_cfg):
        errors.append(f"{path}: required-check workflow must not declare 'on.pull_request.paths(-ignore)'")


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
    check_no_paths_ignore_on_required_workflows(data, path, errors)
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

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"OK: validated {len(files)} workflow file(s) ({total_steps} run step(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
