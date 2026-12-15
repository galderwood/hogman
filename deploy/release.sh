#!/usr/bin/env bash
# Publish a Hogman release to GitHub Releases on galderwood/hogman.
#
#   deploy/release.sh [git-ref]      default: origin/main
#
# Normally run by .github/workflows/release.yml, in two steps so the packaged
# files can be given GitHub build provenance before anything is published:
#   NO_DEPLOY=1 OUT_DIR=<dir> deploy/release.sh <ref>    package only
#   PUBLISH_FROM=<dir> deploy/release.sh <ref>           publish exactly those files
#
# Packages committed code only (never the working folder):
#   hogman-<version>.tar.gz (core/, LICENSE, README.md),
#   hogman-bin-<version>.tar.gz (compiled client CLI + dual-signed join/SHA256SUMS and registrar),
#   standalone hogman-* client binaries + dual-signed hogman-SHA256SUMS{,.sig,.mldsa87.sig}
#   (for `hogman update`), SHA256SUMS, and latest.
#
# Creates the GitHub Release as a draft with every asset uploaded first, verifies
# the asset list, then publishes it as an immutable prerelease (compatible with
# GitHub's immutable releases setting). After staging verification, promote the
# verified tag to `latest` via `.github/workflows/promote.yml`.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
REF="${1:-origin/main}"
cd "$REPO"
git fetch -q origin 2>/dev/null || true
full="$(git rev-parse "$REF^{commit}")"   # a tag resolves to its commit
sha="${full:0:7}"
commit_date="$(TZ=UTC git show -s --format=%cd --date=format-local:%Y.%m.%d "$full")"
ver="$commit_date-$sha"
tag="v$ver"

tarball="hogman-$ver.tar.gz"
bins="hogman-bin-$ver.tar.gz"

# Compiled parts, so servers don't spend half an hour building them. They come
# only from GitHub's build of this exact commit (.github/workflows/build.yml),
# never from this machine, and every file must carry GitHub's signed
# provenance from that workflow before anything is published.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
out="${OUT_DIR:-$work/out}"
mkdir -p "$out"

repo="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
# Standalone attested hogman client binaries + checksums for `hogman update`.
cli_bins=(
  hogman-Darwin-arm64
  hogman-Darwin-x86_64
  hogman-Linux-x86_64
  hogman-Linux-aarch64
  hogman-windows-amd64.exe
  hogman-windows-arm64.exe
)

sums_names() { awk '!/^[[:space:]]*#/ && NF >= 2 { sub(/^\*/, "", $2); print $2 }' "$1" | sort; }

compute_release_serial() {
  if [ -n "${RELEASE_SERIAL:-}" ]; then
    [[ "$RELEASE_SERIAL" =~ ^[1-9][0-9]*$ ]] || { echo "invalid RELEASE_SERIAL: $RELEASE_SERIAL" >&2; exit 1; }
    printf '%s\n' "$RELEASE_SERIAL"
    return 0
  fi
  local now_epoch max_prev=0 prev_tags ptag tmp_sums ser
  now_epoch="$(date -u +%s)"
  [[ "$now_epoch" =~ ^[1-9][0-9]*$ ]] || { echo "invalid UTC epoch timestamp: $now_epoch" >&2; exit 1; }
  prev_tags="$(gh release list --repo "$repo" --exclude-drafts --limit 10 --json tagName --jq '.[].tagName')" \
    || { echo "could not list existing releases on $repo to compute monotonic release serial" >&2; exit 1; }
  tmp_sums="$work/prev-hogman-SHA256SUMS"
  while IFS= read -r ptag; do
    [ -n "$ptag" ] || continue
    rm -f "$tmp_sums"
    if gh release download "$ptag" --repo "$repo" --pattern hogman-SHA256SUMS --output "$tmp_sums" >/dev/null 2>&1; then
      ser="$(awk -F': ' '/^# hogman-release-serial: / { print $2; exit }' "$tmp_sums" | tr -d '\r\n')"
      if [[ "$ser" =~ ^[1-9][0-9]*$ ]] && [ "$ser" -gt "$max_prev" ]; then
        max_prev="$ser"
      fi
    fi
  done <<<"$prev_tags"
  if [ "$now_epoch" -le "$max_prev" ]; then
    printf '%s\n' "$((max_prev + 1))"
  else
    printf '%s\n' "$now_epoch"
  fi
}

build_release_sig() {
  if [ -n "${HOGMAN_RELEASE_SIG_BIN:-}" ]; then
    [ -x "$HOGMAN_RELEASE_SIG_BIN" ] || { echo "HOGMAN_RELEASE_SIG_BIN is not executable: $HOGMAN_RELEASE_SIG_BIN" >&2; exit 1; }
    printf '%s\n' "$HOGMAN_RELEASE_SIG_BIN"
    return 0
  fi
  command -v go >/dev/null 2>&1 || { echo "go toolchain required to build core/join/cmd/release-sig" >&2; exit 1; }
  local sig_src="$work/release-sig-src"
  local sig_bin="$work/release-sig"
  rm -rf "$sig_src"
  mkdir -p "$sig_src"
  git archive --format=tar "$REF" core/go.mod core/go.sum core/internal core/join | tar -x -C "$sig_src"
  ( cd "$sig_src/core" && GOPROXY=off CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$sig_bin" ./join/cmd/release-sig )
  chmod 0755 "$sig_bin"
  printf '%s\n' "$sig_bin"
}

materialize_signing_key() {
  local label="$1" file_val="$2" env_val="$3" dst="$4"
  if [ -n "$file_val" ]; then
    [ -f "$file_val" ] && [ ! -L "$file_val" ] && [ -s "$file_val" ] \
      || { echo "$label key file missing or unreadable: $file_val" >&2; exit 1; }
    printf '%s\n' "$file_val"
    return 0
  fi
  if [ -n "$env_val" ]; then
    ( umask 077; printf '%s\n' "$env_val" > "$dst" )
    printf '%s\n' "$dst"
    return 0
  fi
  echo "missing $label signing key (set ${label}_FILE or $label): refusing to publish unsigned release" >&2
  exit 1
}

package() {
echo "using GitHub's build of $sha..."
# Only push or manual runs on main: a pull-request or non-main run is never
# attested for release. Prefer Gate 1's verified BUILD_RUN_ID when provided,
# and always verify live run metadata on main.
if [ -n "${BUILD_RUN_ID:-}" ]; then
  [[ "$BUILD_RUN_ID" =~ ^[1-9][0-9]*$ ]] || { echo "invalid BUILD_RUN_ID: $BUILD_RUN_ID" >&2; exit 1; }
  run="$BUILD_RUN_ID"
  run_ok="$(gh api "repos/${repo}/actions/runs/${run}" \
    | jq -r --arg sha "$full" --arg repo "$repo" '
      if (.repository != null and .repository.full_name == $repo
          and .path == ".github/workflows/build.yml"
          and .head_sha == $sha
          and .head_branch == "main"
          and (.event == "push" or .event == "workflow_dispatch")
          and .status == "completed"
          and .conclusion == "success") then "ok" else "bad" end')" \
    || { echo "could not verify BUILD_RUN_ID=$run via GitHub API" >&2; exit 1; }
  [ "$run_ok" = "ok" ] || { echo "BUILD_RUN_ID=$run is not a green main build.yml run for $full: not releasing" >&2; exit 1; }
else
  # Filter status/conclusion client-side instead of --status success (GitHub API index bug).
  run="$(gh run list --repo "$repo" --workflow build.yml --branch main --commit "$full" --limit 20 \
          --json databaseId,event,headBranch,status,conclusion \
          --jq '[.[] | select(.status == "completed" and .conclusion == "success" and .headBranch == "main" and (.event == "push" or .event == "workflow_dispatch"))][0].databaseId // empty')"
fi
if [ -z "$run" ]; then
  echo "no successful GitHub main build for $sha yet. Watch it: gh run list --workflow build.yml --branch main" >&2
  echo "(start one: gh workflow run build.yml --ref main)" >&2
  exit 1
fi
if ! gh run download "$run" --repo "$repo" --name "hogman-bin-$full" --dir "$work/prebuilt"; then
  echo "GitHub's build of $sha can't be downloaded (builds are kept 30 days); release a newer commit." >&2
  exit 1
fi
# Reject any symlink or non-regular/non-directory entry inside the downloaded
# build artifact before verifying provenance or archiving into hogman-bin.
bad_entries="$(find "$work/prebuilt" ! -type f ! -type d)"
if [ -n "$bad_entries" ]; then
  echo "unexpected non-regular entries in build artifact (not releasing):" >&2
  printf '%s\n' "$bad_entries" >&2
  exit 1
fi
# Artifacts lose the executable bit.
find "$work/prebuilt" -type f ! -name SHA256SUMS -exec chmod 0755 {} +
checked=0
while IFS= read -r -d '' f; do
  gh attestation verify "$f" --repo "$repo" --deny-self-hosted-runners \
    --signer-workflow "$repo/.github/workflows/build.yml" \
    --source-ref "refs/heads/main" \
    --source-digest "$full" >/dev/null \
    || { echo "no valid provenance for ${f#"$work/"}: not releasing" >&2; exit 1; }
  checked=$((checked + 1))
done < <(find "$work/prebuilt" -type f -print0)
[ "$checked" -gt 0 ] || { echo "GitHub's build of $sha has no files: not releasing" >&2; exit 1; }
echo "provenance checked: $checked files, each built by build.yml@refs/heads/main from $sha on GitHub's runners"

# Refuse to publish a client whose embedded --version doesn't match this release
# (prevents releasing binaries stamped "dev" or built for another commit).
host_cli="$work/prebuilt/join/hogman-$(uname -s)-$(uname -m)"
[ -x "$host_cli" ] || { echo "missing runnable host client binary $(basename "$host_cli"): not releasing" >&2; exit 1; }
got_ver_out="$("$host_cli" --version)"
got_ver="$(printf '%s\n' "$got_ver_out" | awk '{print $2}')"
got_ver="${got_ver#v}"
if [ -z "$got_ver" ] || [ "$got_ver" = "dev" ] || [ "$got_ver" != "$ver" ]; then
  echo "$(basename "$host_cli") reported version '${got_ver:-<empty>}' ('$got_ver_out'), expected '$ver': not releasing" >&2
  exit 1
fi
echo "client version checked: $got_ver_out"

# Validate prebuilt client binaries & SHA256SUMS, then dual-sign (Ed25519 + ML-DSA-87)
# and self-verify against the exact pinned public keys in $REF BEFORE archiving
# hogman-bin-$ver.tar.gz so pen /join/dl/ serves the verified signatures too.
[ -f "$work/prebuilt/join/SHA256SUMS" ] || { echo "missing prebuilt/join/SHA256SUMS: not releasing" >&2; exit 1; }
[ "$(sums_names "$work/prebuilt/join/SHA256SUMS")" = "$(printf '%s\n' "${cli_bins[@]}" | sort)" ] \
  || { echo "prebuilt/join/SHA256SUMS does not list exact client binaries: not releasing" >&2; exit 1; }
for cb in "${cli_bins[@]}"; do
  [ -f "$work/prebuilt/join/$cb" ] || { echo "missing prebuilt/join/$cb: not releasing" >&2; exit 1; }
  cp "$work/prebuilt/join/$cb" "$out/$cb"
done

sig_bin="$(build_release_sig)"
ed_key_file="$(materialize_signing_key CORE_RELEASE_SIGNING_KEY "${CORE_RELEASE_SIGNING_KEY_FILE:-}" "${CORE_RELEASE_SIGNING_KEY:-}" "$work/core-ed25519.key.pem")"
pq_key_file="$(materialize_signing_key CORE_RELEASE_MLDSA87_KEY "${CORE_RELEASE_MLDSA87_KEY_FILE:-}" "${CORE_RELEASE_MLDSA87_KEY:-}" "$work/core-mldsa87.seed.pem")"
release_serial="$(compute_release_serial)"
"$sig_bin" sign \
  --ed25519-key "$ed_key_file" \
  --mldsa87-key "$pq_key_file" \
  --version "$ver" \
  --serial "$release_serial" \
  --in "$work/prebuilt/join/SHA256SUMS" \
  --out-prefix "$work/prebuilt/join/SHA256SUMS"
chmod 0644 "$work/prebuilt/join/SHA256SUMS" "$work/prebuilt/join/SHA256SUMS.sig" "$work/prebuilt/join/SHA256SUMS.mldsa87.sig"
"$sig_bin" verify \
  --in "$work/prebuilt/join/SHA256SUMS" \
  --ed-sig "$work/prebuilt/join/SHA256SUMS.sig" \
  --mldsa87-sig "$work/prebuilt/join/SHA256SUMS.mldsa87.sig" \
  --expect-version "$ver" \
  --min-serial "$release_serial" \
  || { echo "dual Ed25519 + ML-DSA-87 self-verification failed against pinned keys in $REF: not releasing" >&2; exit 1; }
echo "dual-signed prebuilt/join/SHA256SUMS (version=$ver serial=$release_serial, Ed25519 + ML-DSA-87 verified against pinned keys)"

# Only now that the compiled parts and dual signatures check out, package release assets from $REF.
git archive --format=tar --prefix= "$REF" core LICENSE README.md \
  | gzip -9n > "$out/$tarball"
# No macOS file metadata in the bundle (Linux tar warns about it), and every
# entry owned by root (0:0). Without that the archive carries the builder's
# uid and account name: host unpackers run as root, so the files would land
# owned by whichever local user has that uid, and the name would be public.
if tar --version 2>/dev/null | grep -q bsdtar; then
  COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --uid 0 --gid 0 --uname root --gname root \
    -C "$work" -czf "$out/$bins" prebuilt
else
  tar --owner=root:0 --group=root:0 -C "$work" -czf "$out/$bins" prebuilt
fi
# Refuse to publish an archive with any other owner (both archives).
for a in "$out/$tarball" "$out/$bins"; do
  bad="$(tar --numeric-owner -tvzf "$a" | awk '{ o = ($2 ~ "/") ? $2 : $3 "/" $4; if (o != "0/0") n++ } END { print n + 0 }')"
  [ "$bad" = 0 ] || { echo "$(basename "$a"): $bad entries are not owned by 0:0: not releasing" >&2; exit 1; }
  # (root is the name every entry is meant to carry, so skip this when run as root.)
  me="$(id -un)"
  if [ "$me" != root ] && tar -tvzf "$a" | awk '{ print $2, $3, $4 }' | grep -qw -- "$me"; then
    echo "$(basename "$a") contains this account's name: not releasing" >&2; exit 1
  fi
done

cp "$work/prebuilt/join/SHA256SUMS" "$out/hogman-SHA256SUMS"
cp "$work/prebuilt/join/SHA256SUMS.sig" "$out/hogman-SHA256SUMS.sig"
cp "$work/prebuilt/join/SHA256SUMS.mldsa87.sig" "$out/hogman-SHA256SUMS.mldsa87.sig"
( cd "$out"
  if command -v sha256sum >/dev/null; then
    sha256sum -c --quiet hogman-SHA256SUMS
  else
    shasum -a 256 -c --quiet hogman-SHA256SUMS
  fi ) || { echo "hogman-SHA256SUMS verification failed: not releasing" >&2; exit 1; }
"$sig_bin" verify \
  --in "$out/hogman-SHA256SUMS" \
  --ed-sig "$out/hogman-SHA256SUMS.sig" \
  --mldsa87-sig "$out/hogman-SHA256SUMS.mldsa87.sig" \
  --expect-version "$ver" \
  --min-serial "$release_serial" \
  || { echo "hogman-SHA256SUMS dual signature verification failed: not releasing" >&2; exit 1; }

( cd "$out"
  if command -v sha256sum >/dev/null; then
    sha256sum "$tarball" "$bins"
  else
    shasum -a 256 "$tarball" "$bins"
  fi > SHA256SUMS
  printf '%s\n' "$ver" > latest )

echo "compiled bundle $bins ($(du -h "$out/$bins" | cut -f1))"
echo "release $ver ($(du -h "$out/$tarball" | cut -f1)) from $REF"

}

# PUBLISH_FROM=<dir>: publish files an earlier NO_DEPLOY=1 run packaged for this
# same commit, without rebuilding them (a rebuilt archive has a different
# digest, so provenance made for the first one would not match).
if [ -n "${PUBLISH_FROM:-}" ]; then
  [ "${NO_DEPLOY:-}" != 1 ] || { echo "PUBLISH_FROM and NO_DEPLOY=1 together make no sense" >&2; exit 2; }
  out="$(cd "$PUBLISH_FROM" && pwd)"
  [ "$(tr -d '\r\n' < "$out/latest" 2>/dev/null)" = "$ver" ] \
    || { echo "$out was not packaged for $ver: not publishing" >&2; exit 1; }
  for f in "$tarball" "$bins" SHA256SUMS hogman-SHA256SUMS hogman-SHA256SUMS.sig hogman-SHA256SUMS.mldsa87.sig latest "${cli_bins[@]}"; do
    [ -f "$out/$f" ] && [ ! -L "$out/$f" ] || { echo "missing or not a regular file in $out: $f" >&2; exit 1; }
  done
  # `sha256sum -c` only checks the lines a checksum file has, so a shortened
  # file would leave an archive unchecked: each must list exactly its files.
  [ "$(sums_names "$out/SHA256SUMS")" = "$(printf '%s\n' "$tarball" "$bins" | sort)" ] \
    || { echo "$out/SHA256SUMS does not list exactly the two archives: not publishing" >&2; exit 1; }
  [ "$(sums_names "$out/hogman-SHA256SUMS")" = "$(printf '%s\n' "${cli_bins[@]}" | sort)" ] \
    || { echo "$out/hogman-SHA256SUMS does not list exactly the client binaries: not publishing" >&2; exit 1; }
  ( cd "$out"
    if command -v sha256sum >/dev/null; then
      sha256sum -c --quiet SHA256SUMS && sha256sum -c --quiet hogman-SHA256SUMS
    else
      shasum -a 256 -c --quiet SHA256SUMS && shasum -a 256 -c --quiet hogman-SHA256SUMS
    fi ) || { echo "checksums in $out do not match its files: not publishing" >&2; exit 1; }
  sig_bin="$(build_release_sig)"
  "$sig_bin" verify \
    --in "$out/hogman-SHA256SUMS" \
    --ed-sig "$out/hogman-SHA256SUMS.sig" \
    --mldsa87-sig "$out/hogman-SHA256SUMS.mldsa87.sig" \
    --expect-version "$ver" \
    || { echo "hogman-SHA256SUMS dual signature verification failed: not publishing" >&2; exit 1; }
else
  package
fi

if [ "${NO_DEPLOY:-}" != 1 ]; then
  if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then
    echo "release $tag already exists on $repo: not overwriting" >&2
    exit 1
  fi
  release_files=(
    "$out/$tarball" "$out/$bins" "$out/SHA256SUMS" "$out/latest"
    "$out/hogman-SHA256SUMS" "$out/hogman-SHA256SUMS.sig" "$out/hogman-SHA256SUMS.mldsa87.sig"
  )
  for cb in "${cli_bins[@]}"; do
    release_files+=("$out/$cb")
  done
  {
    printf 'Release `%s` from commit `%s` (compiled binaries verified via GitHub build provenance).\n' "$ver" "$full"
    printf '\n### Checksums (`SHA256SUMS`)\n```text\n'
    cat "$out/SHA256SUMS"
    printf '```\n'
    if [ -n "${SIDECAR_IMAGE_REF:-}" ]; then
      [[ "$SIDECAR_IMAGE_REF" =~ ^ghcr\.io/[a-z0-9._-]+/hogman-sidecar:v[0-9A-Za-z._-]+@sha256:[0-9a-f]{64}$ ]] \
        || { echo "invalid SIDECAR_IMAGE_REF: $SIDECAR_IMAGE_REF" >&2; exit 1; }
      sidecar_img="${SIDECAR_IMAGE_REF%%:*}"
      sidecar_tag_part="${SIDECAR_IMAGE_REF#*:}"
      sidecar_tag="${sidecar_tag_part%@*}"
      sidecar_dig="${SIDECAR_IMAGE_REF#*@}"
      [ "$sidecar_tag" = "$tag" ] \
        || { echo "SIDECAR_IMAGE_REF tag '$sidecar_tag' does not match release tag '$tag'" >&2; exit 1; }
      printf '\n### Sidecar container image (`linux/amd64`, `linux/arm64`)\n'
      printf -- '- `%s`\n' "$SIDECAR_IMAGE_REF"
      printf -- '- Verify provenance: `gh attestation verify oci://%s@%s --repo %s --source-ref refs/heads/main --deny-self-hosted-runners --signer-workflow %s/.github/workflows/release.yml`\n' \
        "$sidecar_img" "$sidecar_dig" "$repo" "$repo"
    fi
    if [ -n "${CI_PROVENANCE_FILE:-}" ]; then
      [ -f "$CI_PROVENANCE_FILE" ] && [ ! -L "$CI_PROVENANCE_FILE" ] && [ -s "$CI_PROVENANCE_FILE" ] \
        || { echo "invalid CI_PROVENANCE_FILE: $CI_PROVENANCE_FILE" >&2; exit 1; }
      while IFS= read -r prov_line || [ -n "$prov_line" ]; do
        [ -n "$prov_line" ] || continue
        case "$prov_line" in
          "- \`"*) ;;
          *)
            echo "unexpected line in CI_PROVENANCE_FILE: $prov_line" >&2
            exit 1
            ;;
        esac
      done < "$CI_PROVENANCE_FILE"
      printf '\n### Verified CI runs\n'
      cat "$CI_PROVENANCE_FILE"
    fi
    if [ -x "$REPO/deploy/changelog-fold.sh" ]; then
      notes="$(CHANGELOG_REPO="$REPO" "$REPO/deploy/changelog-fold.sh" --notes "$REF")"
      if [ -n "$notes" ]; then
        printf '\n%s\n' "$notes"
      fi
    fi
  } > "$work/release-notes.md"

  # Upload every asset into a draft release first, verify the asset list, then
  # publish atomically as an immutable prerelease (promote via promote.yml
  # after staging verification).
  gh release create "$tag" \
    --repo "$repo" \
    --draft \
    --target "$full" \
    --title "Hogman $ver" \
    --notes-file "$work/release-notes.md" \
    "${release_files[@]}"

  want_assets="$(printf '%s\n' "$bins" "$tarball" "SHA256SUMS" "latest" "hogman-SHA256SUMS" "hogman-SHA256SUMS.sig" "hogman-SHA256SUMS.mldsa87.sig" "${cli_bins[@]}" | sort)"
  got_assets="$(gh release view "$tag" --repo "$repo" --json assets --jq '[.assets[].name] | sort | join("\n")')"
  if [ "$got_assets" != "$want_assets" ]; then
    echo "draft release $tag asset mismatch (leaving as draft): got '$got_assets'" >&2
    exit 1
  fi

  gh release edit "$tag" --repo "$repo" --draft=false --prerelease --latest=false
  state_ok="$(gh release view "$tag" --repo "$repo" --json isDraft,isPrerelease \
    --jq 'if (.isDraft == false and .isPrerelease == true) then "ok" else "bad" end')"
  [ "$state_ok" = "ok" ] || { echo "release $tag did not land in prerelease state" >&2; exit 1; }

  live=""
  for _ in 1 2 3 4 5; do
    live="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "https://github.com/$repo/releases/download/$tag/latest" 2>/dev/null | tr -d '\r\n' || true)"
    [ "$live" = "$ver" ] && break
    sleep 2
  done
  [ "$live" = "$ver" ] || { echo "prerelease $tag/latest returned '$live', expected '$ver'" >&2; exit 1; }
  echo "prerelease live: https://github.com/$repo/releases/tag/$tag (promote via promote.yml after staging verification)"
fi
