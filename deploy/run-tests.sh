#!/usr/bin/env bash
# Thin tier runner for deploy/tests.json.
#   deploy/run-tests.sh <pr|formal|full> [--suite <name>]... [--list] [--verbose] [--tail <N>]
#
# Manifest suites are executed directly via python3 -I subprocess (shell=False):
# no eval, no sh -c. Passing suites print a 1-line PASS summary and unlink
# their temp log. Failing suites preserve the full untruncated output in a 0600
# log file (D-56), print its path, and display full failure output by default
# (pass --tail N explicitly to limit displayed failure lines, or --verbose to
# stream output live).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MANIFEST="${HOGMAN_TESTS_MANIFEST:-$SCRIPT_DIR/tests.json}"
TAIL_LINES="${HOGMAN_TEST_TAIL_LINES:-}"

usage() {
  echo "usage: deploy/run-tests.sh <pr|formal|full> [--suite <name>]... [--changed [--base <ref>]] [--list] [--verbose] [--tail <N>]" >&2
}

if [ $# -lt 1 ]; then
  usage
  exit 2
fi

case "$1" in
  -h|--help)
    usage
    exit 0
    ;;
esac

TIER="$1"
shift
case "$TIER" in
  pr|formal|full) ;;
  *)
    echo "run-tests: unknown tier '$TIER' (expected pr, formal, or full)" >&2
    usage
    exit 2
    ;;
esac

SUITES=()
LIST=0
VERBOSE=0
CHANGED=0
BASE_REF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --suite)
      [ $# -ge 2 ] || { echo "run-tests: --suite requires a name" >&2; exit 2; }
      SUITES+=("$2")
      shift 2
      ;;
    --changed)
      CHANGED=1
      shift
      ;;
    --base)
      [ $# -ge 2 ] || { echo "run-tests: --base requires a git ref" >&2; exit 2; }
      BASE_REF="$2"
      shift 2
      ;;
    --list)
      LIST=1
      shift
      ;;
    -v|--verbose)
      VERBOSE=1
      shift
      ;;
    --tail)
      [ $# -ge 2 ] || { echo "run-tests: --tail requires an integer" >&2; exit 2; }
      TAIL_LINES="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "run-tests: unknown argument '$1'" >&2
      usage
      exit 2
      ;;
  esac
done

command -v python3 >/dev/null 2>&1 || { echo "run-tests: python3 is required" >&2; exit 1; }
[ -f "$MANIFEST" ] || { echo "run-tests: manifest not found: $MANIFEST" >&2; exit 1; }

cd "$REPO_ROOT"
exec python3 -I - "$MANIFEST" "$REPO_ROOT" "$TIER" "$LIST" "$VERBOSE" "$TAIL_LINES" "$CHANGED" "$BASE_REF" ${SUITES[@]+"${SUITES[@]}"} <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

manifest_path, repo_root, tier, list_only, verbose_flag, tail_arg, changed_flag, base_ref = sys.argv[1:9]
only = sys.argv[9:]
VALID_TIERS = ("pr", "formal", "full")
TIER_INCLUDES = {
    "pr": ("pr",),
    "formal": ("formal",),
    "full": ("pr", "formal", "full"),
}


def die(msg, code=1):
    print(f"run-tests: {msg}", file=sys.stderr)
    sys.exit(code)


tail_lines = None
if tail_arg != "":
    try:
        tail_lines = int(tail_arg)
        if tail_lines < 1:
            raise ValueError("must be >= 1")
    except ValueError:
        die(f"invalid --tail value {tail_arg!r} (expected positive integer)", 2)

verbose = verbose_flag == "1"
changed_only = changed_flag == "1"
has_nextest = shutil.which("cargo-nextest") is not None

affected_info = None
if changed_only:
    selector_cmd = [sys.executable, "-I", os.path.join(repo_root, "deploy", "affected-crates.py"), "--format", "json"]
    if base_ref:
        selector_cmd.extend(["--base", base_ref])
    sel = subprocess.run(selector_cmd, cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if sel.returncode == 0 and sel.stdout.strip():
        try:
            affected_info = json.loads(sel.stdout)
        except ValueError:
            affected_info = {"mode": "workspace", "reason": "invalid selector JSON (fail-closed)", "crates": []}
    else:
        affected_info = {"mode": "workspace", "reason": f"selector failed (exit {sel.returncode}, fail-closed)", "crates": []}
    print(
        f"run-tests: --changed selector -> mode={affected_info.get('mode')} ({affected_info.get('reason')})",
        flush=True,
    )

try:
    with open(manifest_path, encoding="utf-8") as fh:
        doc = json.load(fh)
except (OSError, ValueError) as exc:
    die(f"cannot read manifest {manifest_path}: {exc}")

suites = doc.get("suites") if isinstance(doc, dict) else None
if not isinstance(suites, list) or not suites:
    die("manifest has no suites list")

included_tiers = TIER_INCLUDES[tier]
seen_names = set()
selected = []
for s in suites:
    if not isinstance(s, dict):
        die("manifest suite entry is not an object")
    for key in ("name", "tier", "path", "cmd"):
        if key not in s:
            die(f"manifest suite missing {key!r}: {s!r}")
    name = s["name"]
    if not isinstance(name, str) or not name:
        die(f"manifest suite has invalid name: {name!r}")
    if name in seen_names:
        die(f"duplicate suite name {name!r}")
    seen_names.add(name)
    suite_tier = s["tier"]
    if suite_tier not in VALID_TIERS:
        die(f"suite {name!r} has invalid tier {suite_tier!r}")
    if suite_tier not in included_tiers:
        continue
    if only and name not in only:
        continue
    selected.append(s)

if only:
    found = {s["name"] for s in selected}
    missing = [n for n in only if n not in found]
    if missing:
        die(f"no suite named {missing!r} in tier {tier!r}", 2)
if not selected:
    die(f"no suites registered for tier {tier!r}")

if list_only == "1":
    for s in selected:
        print(f"{s['tier']}\t{s['name']}\t{json.dumps(s['cmd'])}")
    sys.exit(0)

os.umask(0o077)
passed = 0
skipped = 0
failed = 0
total_start = time.monotonic()

for s in selected:
    name = s["name"]
    path = s["path"]
    cmd = s["cmd"]
    if not isinstance(cmd, list) or not cmd or not all(isinstance(a, str) and a for a in cmd):
        print(f"FAIL {name} (invalid cmd in manifest)", flush=True)
        failed += 1
        continue
    if not isinstance(path, str) or not path or not os.path.exists(os.path.join(repo_root, path)):
        print(f"FAIL {name} (missing suite path: {path!r})", flush=True)
        failed += 1
        continue

    cwd = os.path.join(repo_root, s.get("cwd") or ".")
    cmd = list(cmd)

    # Apply --changed crate scoping (RT-5/RT-13) and optional cargo-nextest (RT-13c)
    if name in ("rust-clippy", "rust-test"):
        if affected_info is not None:
            mode = affected_info.get("mode")
            if mode == "none":
                skipped += 1
                print(f"SKIP {name} (0.0s, {affected_info.get('reason')})", flush=True)
                continue
            if mode == "packages" and "--workspace" in cmd:
                idx = cmd.index("--workspace")
                pkg_flags = []
                for c in affected_info.get("crates") or []:
                    pkg_flags.extend(["-p", c])
                cmd = cmd[:idx] + pkg_flags + cmd[idx + 1:]
        if name == "rust-test" and has_nextest and cmd[:2] == ["cargo", "test"]:
            cmd = ["cargo", "nextest", "run", "--retries", "0", "--no-tests=fail"] + cmd[2:]

    exe = cmd[0]
    if "/" in exe and not os.path.isabs(exe):
        exe = os.path.join(repo_root, exe)
    argv = [exe] + cmd[1:]

    if verbose:
        print(f"=== [{s['tier']}] {name}: {json.dumps(cmd)}", flush=True)

    start = time.monotonic()
    log_path = None
    if verbose:
        try:
            rc = subprocess.run(argv, cwd=cwd, shell=False, check=False).returncode
        except OSError as exc:
            print(f"run-tests: cannot execute {cmd[0]!r}: {exc}", file=sys.stderr, flush=True)
            rc = 127
    else:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)
        fd, log_path = tempfile.mkstemp(prefix=f"hogman-test-{safe_name}-", suffix=".log")
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        try:
            with os.fdopen(fd, "wb") as log_fh:
                try:
                    rc = subprocess.run(
                        argv,
                        cwd=cwd,
                        shell=False,
                        check=False,
                        stdout=log_fh,
                        stderr=subprocess.STDOUT,
                    ).returncode
                except OSError as exc:
                    msg = f"cannot execute {cmd[0]!r}: {exc}\n".encode("utf-8", errors="replace")
                    log_fh.write(msg)
                    rc = 127
        except Exception:
            try:
                os.unlink(log_path)
            except OSError:
                pass
            raise

    elapsed = time.monotonic() - start
    if rc == 0:
        passed += 1
        if log_path is not None:
            try:
                os.unlink(log_path)
            except OSError:
                pass
        print(f"PASS {name} ({elapsed:.1f}s)", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} (exit {rc}, {elapsed:.1f}s)", flush=True)
        if not verbose and log_path is not None:
            print(f"  full log (0600): {log_path}", flush=True)
            try:
                with open(log_path, encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError as exc:
                lines = [f"(could not read log {log_path}: {exc})"]
            if tail_lines is not None and len(lines) > tail_lines:
                omitted = len(lines) - tail_lines
                print(
                    f"  ... ({omitted} lines omitted; full log preserved at {log_path})",
                    flush=True,
                )
                lines = lines[-tail_lines:]
            for line in lines:
                print(f"  | {line}", flush=True)

total_elapsed = time.monotonic() - total_start
ran = passed + failed
if failed:
    print(f"run-tests: FAIL ({failed}/{ran} failed, {skipped} skipped, {total_elapsed:.1f}s)", flush=True)
    sys.exit(1)
if skipped:
    print(f"run-tests: PASS ({passed}/{ran} ran, {skipped} skipped, {total_elapsed:.1f}s)", flush=True)
else:
    print(f"run-tests: PASS ({passed}/{ran} suites, {total_elapsed:.1f}s)", flush=True)
sys.exit(0)
PY
