#!/usr/bin/env bash
# Offline stubbed-gh + stubbed-curl unit tests for T-56 draft-until-promote and
# GitHub Immutable Releases enforcement in .github/workflows/promote.yml and
# .github/workflows/release.yml.
#
# Extracts the exact marker-bounded shell snippets directly from the live
# workflows so tests and production workflow logic cannot drift.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROMOTE_YML="$REPO_ROOT/.github/workflows/promote.yml"
RELEASE_YML="$REPO_ROOT/.github/workflows/release.yml"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "  ok: $*" >&2; }

extract_block() {
  local yml="$1" begin_marker="$2" end_marker="$3" out_path="$4"
  python3 -IB - "$yml" "$begin_marker" "$end_marker" "$out_path" <<'PY'
import sys, textwrap
yml, begin_m, end_m, out_p = sys.argv[1:5]
lines = open(yml, encoding="utf-8").read().splitlines()
try:
    start = next(i for i, l in enumerate(lines) if begin_m in l) + 1
    end = next(i for i in range(start, len(lines)) if end_m in lines[i])
except StopIteration:
    sys.exit(f"missing markers {begin_m!r} .. {end_m!r} in {yml}")
body = textwrap.dedent("\n".join(lines[start:end]))
with open(out_p, "w", encoding="utf-8") as fh:
    fh.write("set -euo pipefail\n" + body + "\n")
PY
}

TAG_GATE_SNIPPET="$TMP/promote_tag_gate.sh"
PROMOTE_PUBLISH_SNIPPET="$TMP/promote_publish.sh"
RELEASE_PUBLISH_SNIPPET="$TMP/release_publish.sh"

extract_block "$PROMOTE_YML" "# --- BEGIN PROMOTE TAG GATE ---" "# --- END PROMOTE TAG GATE ---" "$TAG_GATE_SNIPPET"
extract_block "$PROMOTE_YML" "# --- BEGIN DRAFT PROMOTE PUBLISH ---" "# --- END DRAFT PROMOTE PUBLISH ---" "$PROMOTE_PUBLISH_SNIPPET"
extract_block "$RELEASE_YML" "# --- BEGIN RELEASE DRAFT PUBLISH ---" "# --- END RELEASE DRAFT PUBLISH ---" "$RELEASE_PUBLISH_SNIPPET"

# Prepare realistic dummy 12 base assets + 3 promotion assets and compute SHA-256 digests.
RUNNER_TEMP_DIR="$TMP/runner_temp"
ASSETS_DIR="$RUNNER_TEMP_DIR/release-assets"
PROMO_DIR="$RUNNER_TEMP_DIR/promote-attest"
mkdir -p "$ASSETS_DIR" "$PROMO_DIR"
printf '## Hogman v0.2.18\n' > "$RUNNER_TEMP_DIR/release-notes.md"

BASE_NAMES=(
  "hogman-darwin-amd64"
  "hogman-darwin-arm64"
  "hogman-linux-amd64"
  "hogman-linux-arm64"
  "hogman-windows-amd64.exe"
  "install.sh"
  "install.ps1"
  "SHA256SUMS"
  "latest"
  "hogman-SHA256SUMS"
  "hogman-SHA256SUMS.sig"
  "hogman-SHA256SUMS.mldsa87.sig"
)
for n in "${BASE_NAMES[@]}"; do
  printf 'payload-for-%s-v0.2.18\n' "$n" > "$ASSETS_DIR/$n"
done
printf '0.2.18\n' > "$ASSETS_DIR/latest"

PROMO_NAMES=(
  "hogman-PROMOTION"
  "hogman-PROMOTION.sig"
  "hogman-PROMOTION.ml-dsa-87.sig"
)
for n in "${PROMO_NAMES[@]}"; do
  printf 'promo-bytes-for-%s\n' "$n" > "$PROMO_DIR/$n"
done

DIGEST_INFO="$(python3 -IB - "$ASSETS_DIR" "$PROMO_DIR" <<'PY'
import hashlib, json, os, sys
assets_dir, promo_dir = sys.argv[1:3]
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()
base = {n: "sha256:" + sha(os.path.join(assets_dir, n)) for n in sorted(os.listdir(assets_dir))}
promo = {n: "sha256:" + sha(os.path.join(promo_dir, n)) for n in sorted(os.listdir(promo_dir))}
print(json.dumps(base, sort_keys=True, separators=(",", ":")))
print(sha(os.path.join(assets_dir, "hogman-SHA256SUMS")))
print(json.dumps(promo, sort_keys=True, separators=(",", ":")))
PY
)"
{
  IFS= read -r BASE_JSON
  IFS= read -r SUMS_SHA256
  IFS= read -r PROMO_JSON
} <<<"$DIGEST_INFO"

# Create stateful stubbed `gh` and `curl` on PATH.
BIN_DIR="$TMP/bin"
mkdir -p "$BIN_DIR"

cat > "$BIN_DIR/curl" <<'CURL'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${STUB_CURL_LATEST:-0.2.18}"
CURL
chmod +x "$BIN_DIR/curl"

cat > "$BIN_DIR/gh" <<'GH'
#!/usr/bin/env python3
import hashlib, json, os, sys

state_path = os.environ["STUB_STATE"]
log_path = os.environ["STUB_LOG"]
mode = os.environ.get("STUB_MODE", "happy")
args = sys.argv[1:]

with open(state_path, "r", encoding="utf-8") as fh:
    state = json.load(fh)

def record(entry):
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(entry + "\n")

def save():
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return "sha256:" + h.hexdigest()

if not args:
    sys.exit("gh stub: no args")

if args[0] == "api":
    method = "GET"
    paginate = False
    slurp = False
    fields = {}
    endpoint = None
    i = 1
    while i < len(args):
        a = args[i]
        if a in ("-X", "--method"):
            method = args[i + 1]
            i += 2
        elif a == "--paginate":
            paginate = True
            i += 1
        elif a == "--slurp":
            slurp = True
            i += 1
        elif a in ("-F", "-f"):
            k, v = args[i + 1].split("=", 1)
            if a == "-F":
                if v == "true":
                    v = True
                elif v == "false":
                    v = False
            fields[k] = v
            i += 2
        elif a.startswith("-"):
            sys.exit(f"gh stub: unhandled api flag {a}")
        else:
            endpoint = a
            i += 1

    record(f"API {method} {endpoint}")

    if method == "GET" and endpoint.endswith("/releases?per_page=100"):
        rels = state["releases"]
        out = [rels] if slurp else rels
        print(json.dumps(out))
        sys.exit(0)

    if method == "GET" and "/releases/tags/" in endpoint:
        tag = endpoint.rsplit("/releases/tags/", 1)[1]
        for r in state["releases"]:
            if r["tag_name"] == tag and not r["draft"]:
                print(json.dumps(r))
                sys.exit(0)
        sys.stderr.write("HTTP 404 Not Found\n")
        sys.exit(1)

    if method == "GET" and endpoint.endswith("/releases/latest"):
        for r in state["releases"]:
            if r.get("is_latest") and not r["draft"] and not r["prerelease"]:
                print(json.dumps(r))
                sys.exit(0)
        sys.stderr.write("HTTP 404 Not Found\n")
        sys.exit(1)

    if method == "GET" and "/releases/" in endpoint:
        rid = int(endpoint.rsplit("/releases/", 1)[1])
        for r in state["releases"]:
            if r["id"] == rid:
                if mode == "toctou_swap_pre_publish" and state.get("uploaded_promo") and r["draft"]:
                    for a in r["assets"]:
                        if a["name"] == "hogman-linux-amd64":
                            a["digest"] = "sha256:" + ("0" * 64)
                elif mode == "toctou_extra_asset_pre_publish" and state.get("uploaded_promo") and r["draft"]:
                    if not any(a["name"] == "injected-extra.bin" for a in r["assets"]):
                        r["assets"].append({
                            "id": 9999,
                            "name": "injected-extra.bin",
                            "state": "uploaded",
                            "digest": "sha256:" + ("e" * 64),
                        })
                print(json.dumps(r))
                sys.exit(0)
        sys.stderr.write("HTTP 404 Not Found\n")
        sys.exit(1)

    if method == "DELETE" and "/releases/assets/" in endpoint:
        aid = int(endpoint.rsplit("/releases/assets/", 1)[1])
        for r in state["releases"]:
            r["assets"] = [a for a in r["assets"] if a["id"] != aid]
        save()
        print("{}")
        sys.exit(0)

    if method == "PATCH" and "/releases/" in endpoint:
        rid = int(endpoint.rsplit("/releases/", 1)[1])
        for r in state["releases"]:
            if r["id"] == rid:
                if "draft" in fields:
                    r["draft"] = fields["draft"]
                if "prerelease" in fields:
                    r["prerelease"] = fields["prerelease"]
                if fields.get("make_latest") in (True, "true"):
                    for other in state["releases"]:
                        other["is_latest"] = False
                    r["is_latest"] = True
                if not r["draft"]:
                    r["immutable"] = False if mode == "immutable_false_after_publish" else True
                    if mode == "post_publish_digest_drift":
                        for a in r["assets"]:
                            if a["name"] == "hogman-PROMOTION":
                                a["digest"] = "sha256:" + ("f" * 64)
                save()
                print(json.dumps(r))
                sys.exit(0)
        sys.stderr.write("HTTP 404 Not Found\n")
        sys.exit(1)

    sys.exit(f"gh stub: unhandled api {method} {endpoint}")

if args[0] == "release" and args[1] == "upload":
    tag = args[2]
    files = []
    i = 3
    while i < len(args):
        if args[i] in ("--repo", "-R"):
            i += 2
        elif args[i] == "--clobber":
            i += 1
        else:
            files.append(args[i])
            i += 1
    record(f"RELEASE_UPLOAD {tag} count={len(files)}")
    rel = next((r for r in state["releases"] if r["tag_name"] == tag), None)
    if rel is None:
        sys.exit(f"gh stub: release {tag} not found for upload")
    if not rel["draft"] and rel.get("immutable"):
        sys.stderr.write("HTTP 422 Cannot upload assets to an immutable release\n")
        sys.exit(1)
    for fpath in files:
        name = os.path.basename(fpath)
        rel["assets"] = [a for a in rel["assets"] if a["name"] != name]
        state["next_asset_id"] += 1
        rel["assets"].append({
            "id": state["next_asset_id"],
            "name": name,
            "state": "uploaded",
            "digest": sha256_file(fpath),
        })
    state["uploaded_promo"] = True
    save()
    sys.exit(0)

if args[0] == "release" and args[1] == "create":
    tag = args[2]
    target = ""
    draft = False
    prerelease = False
    files = []
    i = 3
    while i < len(args):
        a = args[i]
        if a in ("--repo", "-R", "--title", "--notes-file"):
            i += 2
        elif a == "--target":
            target = args[i + 1]
            i += 2
        elif a == "--draft":
            draft = True
            i += 1
        elif a == "--prerelease":
            prerelease = True
            i += 1
        elif a.startswith("--latest="):
            i += 1
        elif a.startswith("-"):
            sys.exit(f"gh stub: unhandled create flag {a}")
        else:
            files.append(a)
            i += 1
    record(f"RELEASE_CREATE {tag} draft={draft} prerelease={prerelease} count={len(files)}")
    assets = []
    for fpath in files:
        state["next_asset_id"] += 1
        assets.append({
            "id": state["next_asset_id"],
            "name": os.path.basename(fpath),
            "state": "uploaded",
            "digest": sha256_file(fpath),
        })
    state["next_rel_id"] += 1
    state["releases"].append({
        "id": state["next_rel_id"],
        "tag_name": tag,
        "target_commitish": target,
        "draft": draft,
        "prerelease": prerelease,
        "immutable": False,
        "is_latest": False,
        "assets": assets,
    })
    save()
    sys.exit(0)

if args[0] == "release" and args[1] == "edit":
    tag = args[2]
    draft = None
    prerelease = None
    i = 3
    while i < len(args):
        a = args[i]
        if a in ("--repo", "-R"):
            i += 2
        elif a == "--draft=false":
            draft = False
            i += 1
        elif a == "--prerelease":
            prerelease = True
            i += 1
        elif a.startswith("--latest="):
            i += 1
        else:
            sys.exit(f"gh stub: unhandled edit flag {a}")
    record(f"RELEASE_EDIT {tag} draft={draft} prerelease={prerelease}")
    rel = next((r for r in state["releases"] if r["tag_name"] == tag), None)
    if rel is None:
        sys.exit(f"gh stub: release {tag} not found for edit")
    if draft is not None:
        rel["draft"] = draft
    if prerelease is not None:
        rel["prerelease"] = prerelease
    if not rel["draft"]:
        rel["immutable"] = False if mode == "rc_immutable_false" else True
    save()
    sys.exit(0)

sys.exit(f"gh stub: unsupported command {args!r}")
GH
chmod +x "$BIN_DIR/gh"

COMMIT_SHA="1111111111111111111111111111111111111111"

make_promote_state() {
  local out_state="$1" variant="$2"
  python3 -IB - "$out_state" "$variant" "$BASE_JSON" "$PROMO_JSON" "$COMMIT_SHA" <<'PY'
import json, sys
out_p, variant, base_raw, promo_raw, commit = sys.argv[1:6]
base = json.loads(base_raw)
promo = json.loads(promo_raw)
assets = []
aid = 100
for name, dig in sorted(base.items()):
    aid += 1
    d = dig
    if variant == "changed_digest" and name == "hogman-linux-amd64":
        d = "sha256:" + ("a" * 64)
    elif variant == "null_digest" and name == "hogman-linux-amd64":
        d = None
    assets.append({"id": aid, "name": name, "state": "uploaded", "digest": d})

if variant == "extra_asset":
    aid += 1
    assets.append({"id": aid, "name": "evil.bin", "state": "uploaded", "digest": "sha256:" + ("b" * 64)})
elif variant == "stuck_draft":
    # Prior interrupted run left stale hogman-PROMOTION* assets (only 2 of 3, with stale digests).
    for pname in ("hogman-PROMOTION", "hogman-PROMOTION.sig"):
        aid += 1
        assets.append({"id": aid, "name": pname, "state": "uploaded", "digest": "sha256:" + ("c" * 64)})

rel = {
    "id": 777,
    "tag_name": "v0.2.18",
    "target_commitish": commit,
    "draft": variant != "already_published",
    "prerelease": True,
    "immutable": variant == "already_published",
    "is_latest": False,
    "assets": assets,
}
state = {
    "releases": [rel],
    "next_rel_id": 800,
    "next_asset_id": 500,
    "uploaded_promo": False,
}
with open(out_p, "w", encoding="utf-8") as fh:
    json.dump(state, fh)
PY
}

run_tag_gate() {
  local tag="$1" want="$2" label="$3"
  local rc=0
  (tag="$tag" bash "$TAG_GATE_SNIPPET") >/dev/null 2>&1 || rc=$?
  if [ "$want" = "pass" ] && [ "$rc" -ne 0 ]; then
    fail "$label: expected pass, got rc=$rc"
  elif [ "$want" = "fail" ] && [ "$rc" -eq 0 ]; then
    fail "$label: expected fail, got rc=0"
  fi
  ok "$label"
}

run_promote_case() {
  local variant="$1" mode="$2" want="$3" label="$4"
  local st="$TMP/state_${label}.json"
  local lg="$TMP/log_${label}.txt"
  : > "$lg"
  make_promote_state "$st" "$variant"
  local rc=0
  (
    export PATH="$BIN_DIR:$PATH"
    export STUB_STATE="$st"
    export STUB_LOG="$lg"
    export STUB_MODE="$mode"
    export STUB_CURL_LATEST="0.2.18"
    export GITHUB_REPOSITORY="galderwood/hogman"
    export RUNNER_TEMP="$RUNNER_TEMP_DIR"
    export TAG="v0.2.18"
    export TAG_COMMIT="$COMMIT_SHA"
    export CAND_SERIAL="1798700000"
    export SHA256SUMS_SHA256="$SUMS_SHA256"
    export PREV_LATEST_TAG="v0.2.17"
    export PREV_LATEST_SERIAL="1798600000"
    export EXPECTED_ASSETS_JSON="$BASE_JSON"
    bash "$PROMOTE_PUBLISH_SNIPPET"
  ) >"$TMP/out_${label}.log" 2>&1 || rc=$?

  if [ "$want" = "pass" ] && [ "$rc" -ne 0 ]; then
    cat "$TMP/out_${label}.log" >&2
    fail "$label: expected pass, got rc=$rc"
  elif [ "$want" = "fail" ] && [ "$rc" -eq 0 ]; then
    cat "$TMP/out_${label}.log" >&2
    fail "$label: expected fail, got rc=0"
  fi
}

echo "=== 1. promote.yml bare-semver tag gate ==="
run_tag_gate "v0.2.18" pass "tag_gate_bare_semver"
run_tag_gate "v0.2.18-rc.1" fail "tag_gate_refuses_rc"
run_tag_gate "v0.2.18-beta.2" fail "tag_gate_refuses_beta"
run_tag_gate "0.2.18" fail "tag_gate_refuses_missing_v"

echo "=== 2. promote.yml draft verify -> upload -> pre-publish -> PATCH -> immutable check ==="
run_promote_case "normal" "happy" "pass" "promote_happy"
# Assert strict call ordering: GET(draft) -> UPLOAD -> GET(pre-publish) -> PATCH -> GET(post-publish) -> GET(latest)
python3 -IB - "$TMP/log_promote_happy.txt" <<'PY'
import sys
lines = [l.strip() for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
want_order = [
    "API GET repos/galderwood/hogman/releases?per_page=100",
    "API GET repos/galderwood/hogman/releases/777",
    "RELEASE_UPLOAD v0.2.18 count=3",
    "API GET repos/galderwood/hogman/releases/777",
    "API PATCH repos/galderwood/hogman/releases/777",
    "API GET repos/galderwood/hogman/releases/777",
    "API GET repos/galderwood/hogman/releases/latest",
]
if lines != want_order:
    sys.exit(f"unexpected call order:\n  got:  {lines}\n  want: {want_order}")
PY
ok "promote_happy (strict pre-publish verify -> PATCH -> post-publish immutable order)"

run_promote_case "extra_asset" "happy" "fail" "promote_extra_asset"
grep -q "RELEASE_UPLOAD\|API PATCH" "$TMP/log_promote_extra_asset.txt" \
  && fail "promote_extra_asset: must not upload or PATCH when extra asset exists"
ok "promote_extra_asset (refused before upload/PATCH)"

run_promote_case "changed_digest" "happy" "fail" "promote_changed_digest"
grep -q "RELEASE_UPLOAD\|API PATCH" "$TMP/log_promote_changed_digest.txt" \
  && fail "promote_changed_digest: must not upload or PATCH when digest changed"
ok "promote_changed_digest (refused before upload/PATCH)"

run_promote_case "null_digest" "happy" "fail" "promote_null_digest"
grep -q "RELEASE_UPLOAD\|API PATCH" "$TMP/log_promote_null_digest.txt" \
  && fail "promote_null_digest: must not upload or PATCH when digest is null"
ok "promote_null_digest (refused before upload/PATCH)"

run_promote_case "normal" "toctou_swap_pre_publish" "fail" "promote_toctou_swap"
grep -q "API PATCH" "$TMP/log_promote_toctou_swap.txt" \
  && fail "promote_toctou_swap: must not PATCH when digest tampered between upload and pre-publish"
ok "promote_toctou_swap (refused before PATCH; draft never auto-published)"

run_promote_case "normal" "toctou_extra_asset_pre_publish" "fail" "promote_toctou_extra_asset"
grep -q "API PATCH" "$TMP/log_promote_toctou_extra_asset.txt" \
  && fail "promote_toctou_extra_asset: must not PATCH when unexpected extra asset injected between upload and pre-publish"
grep -q "pre-publish asset set mismatch" "$TMP/out_promote_toctou_extra_asset.log" \
  || fail "promote_toctou_extra_asset: expected pre-publish asset set mismatch error"
ok "promote_toctou_extra_asset (refused extra asset injected pre-publish; zero PATCH)"

run_promote_case "normal" "immutable_false_after_publish" "fail" "promote_immutable_false"
grep -q "PUBLISHED as latest but is NOT immutable" "$TMP/out_promote_immutable_false.log" \
  || fail "promote_immutable_false: expected clear PUBLISHED-but-NOT-immutable do-not-rerun error"
grep -q "do NOT re-run promote" "$TMP/out_promote_immutable_false.log" \
  || fail "promote_immutable_false: expected do-not-rerun guidance"
ok "promote_immutable_false (hard failure with do-not-rerun guidance when immutable=false post-publish)"

run_promote_case "normal" "post_publish_digest_drift" "fail" "promote_post_publish_drift"
grep -q "post-publish digest changed" "$TMP/out_promote_post_publish_drift.log" \
  || fail "promote_post_publish_drift: expected post-publish digest drift error"
ok "promote_post_publish_drift (hard failure on post-publish digest change)"

run_promote_case "already_published" "happy" "fail" "promote_already_published"
grep -q "RELEASE_UPLOAD\|API PATCH" "$TMP/log_promote_already_published.txt" \
  && fail "promote_already_published: must not upload or PATCH already-published release"
ok "promote_already_published (refused before upload/PATCH)"

run_promote_case "stuck_draft" "happy" "pass" "promote_stuck_draft_rerun"
# Assert stale hogman-PROMOTION* assets (IDs 113 and 114) were deleted, base assets untouched, then published cleanly.
grep -q "API DELETE repos/galderwood/hogman/releases/assets/113" "$TMP/log_promote_stuck_draft_rerun.txt" \
  || fail "promote_stuck_draft_rerun: expected delete of stale promo asset 113"
grep -q "API DELETE repos/galderwood/hogman/releases/assets/114" "$TMP/log_promote_stuck_draft_rerun.txt" \
  || fail "promote_stuck_draft_rerun: expected delete of stale promo asset 114"
[ "$(grep -c "API DELETE" "$TMP/log_promote_stuck_draft_rerun.txt")" -eq 2 ] \
  || fail "promote_stuck_draft_rerun: must delete ONLY the 2 stale promo assets"
ok "promote_stuck_draft_rerun (cleaned stale promo assets only, re-verified all 15, published)"

echo "=== 3. release.yml draft for bare semver vs immediate immutable prerelease for -rc ==="
run_release_case() {
  local tag="$1" mode="$2" existing_tag="$3" want="$4" label="$5"
  local st="$TMP/state_${label}.json"
  local lg="$TMP/log_${label}.txt"
  : > "$lg"
  python3 -IB - "$st" "$existing_tag" "$COMMIT_SHA" <<'PY'
import json, sys
out_p, existing_tag, commit = sys.argv[1:4]
rels = []
if existing_tag:
    rels.append({
        "id": 99,
        "tag_name": existing_tag,
        "target_commitish": commit,
        "draft": True,
        "prerelease": True,
        "immutable": False,
        "is_latest": False,
        "assets": [],
    })
with open(out_p, "w", encoding="utf-8") as fh:
    json.dump({"releases": rels, "next_rel_id": 200, "next_asset_id": 300, "uploaded_promo": False}, fh)
PY
  local rc=0
  (
    export PATH="$BIN_DIR:$PATH"
    export STUB_STATE="$st"
    export STUB_LOG="$lg"
    export STUB_MODE="$mode"
    export GITHUB_REPOSITORY="galderwood/hogman"
    export RUNNER_TEMP="$RUNNER_TEMP_DIR"
    export notes="$RUNNER_TEMP_DIR/release-notes.md"
    export TAG="$tag"
    export COMMIT="$COMMIT_SHA"
    bash "$RELEASE_PUBLISH_SNIPPET"
  ) >"$TMP/out_${label}.log" 2>&1 || rc=$?
  if [ "$want" = "pass" ] && [ "$rc" -ne 0 ]; then
    cat "$TMP/out_${label}.log" >&2
    fail "$label: expected pass, got rc=$rc"
  elif [ "$want" = "fail" ] && [ "$rc" -eq 0 ]; then
    cat "$TMP/out_${label}.log" >&2
    fail "$label: expected fail, got rc=0"
  fi
}

run_release_case "v0.2.18" "happy" "" "pass" "release_bare_stays_draft"
grep -q "RELEASE_EDIT" "$TMP/log_release_bare_stays_draft.txt" \
  && fail "release_bare_stays_draft: bare semver must NOT call gh release edit --draft=false"
ok "release_bare_stays_draft (12 assets created in draft=true, never auto-published)"

run_release_case "v0.2.18-rc.1" "happy" "" "pass" "release_rc_publishes_immutable"
grep -q "RELEASE_EDIT v0.2.18-rc.1 draft=False prerelease=True" "$TMP/log_release_rc_publishes_immutable.txt" \
  || fail "release_rc_publishes_immutable: -rc tag must publish immediately as prerelease"
ok "release_rc_publishes_immutable (-rc published immediately with immutable=true)"

run_release_case "v0.2.18-rc.1" "rc_immutable_false" "" "fail" "release_rc_immutable_false"
grep -q "PUBLISHED but is NOT immutable" "$TMP/out_release_rc_immutable_false.log" \
  || fail "release_rc_immutable_false: expected clear PUBLISHED-but-NOT-immutable error"
ok "release_rc_immutable_false (hard failure with do-not-rerun guidance if -rc published with immutable=false)"

run_release_case "v0.2.18" "happy" "v0.2.18" "fail" "release_refuses_existing_draft"
grep -q "RELEASE_CREATE" "$TMP/log_release_refuses_existing_draft.txt" \
  && fail "release_refuses_existing_draft: must not create duplicate release when draft already exists"
ok "release_refuses_existing_draft (refused existing draft before release create)"

echo "PASS: all 17 T-56 draft-until-promote and immutable release tests passed"
