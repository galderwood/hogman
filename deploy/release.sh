#!/usr/bin/env bash
# Preflight and dispatch a Hogman V2 prerelease via `.github/workflows/release.yml`.
#
# Usage:
#   deploy/release.sh <v2-semver-tag>              validate tag and print dispatch commands
#   deploy/release.sh --dispatch <v2-semver-tag>   validate tag and trigger release.yml
#
# Hogman V2 release binaries (`hogman-*`, `hogman-hostd-*`) and multi-arch
# `FROM scratch` sidecar images are compiled, dual-signed (`Ed25519` domain-separated
# + FIPS 204 `ML-DSA-87` with `hogman-client-release-v2`), SLSA-attested, and
# published strictly by `.github/workflows/release.yml` as an immutable prerelease.
# Production promotion to `/releases/latest` happens exclusively via
# `.github/workflows/promote.yml` with explicit governance references.
set -euo pipefail

usage() {
  echo "usage: deploy/release.sh [--dispatch] <v2-semver-tag>  (e.g. v2.0.0-alpha.0 or v2.0.0)" >&2
  exit 2
}

dispatch=0
if [ "${1:-}" = "--dispatch" ]; then
  dispatch=1
  shift
fi
[ $# -eq 1 ] || usage
tag="$1"

if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || [[ "$tag" == *..* ]]; then
  echo "release.sh: invalid V2 semver tag '$tag' (expected vX.Y.Z or vX.Y.Z-pre)" >&2
  exit 1
fi
ver="${tag#v}"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

git fetch --no-tags origin main "refs/tags/${tag}:refs/tags/${tag}"
full="$(git rev-parse --verify "refs/tags/${tag}^{commit}" 2>/dev/null)" \
  || { echo "release.sh: git tag '$tag' not found (create and push an annotated tag on main first)" >&2; exit 1; }
git merge-base --is-ancestor "$full" origin/main \
  || { echo "release.sh: tag '$tag' ($full) is not an ancestor of origin/main" >&2; exit 1; }

cargo_ver="$(git show "${full}:Cargo.toml" | awk '
  /^\[workspace\.package\]/ { in_sec=1; next }
  /^\[/ { in_sec=0 }
  in_sec && /^version[[:space:]]*=/ {
    gsub(/^[^"]*"|".*$/, "")
    print
    exit
  }
')"
if [ "$cargo_ver" != "$ver" ]; then
  echo "release.sh: tag version '$ver' != Cargo.toml workspace version '${cargo_ver:-<empty>}' at $full" >&2
  exit 1
fi

"$REPO/deploy/changelog-fold.sh" --check
python3 -IB "$REPO/deploy/check-workflows.py" "$REPO/.github/workflows"

command -v gh >/dev/null 2>&1 \
  || { echo "release.sh: required 'gh' CLI not found on PATH" >&2; exit 1; }
repo_slug="$(gh repo view --json nameWithOwner -q .nameWithOwner)" \
  || { echo "release.sh: failed resolving GitHub repository via 'gh repo view'" >&2; exit 1; }
if gh release view "$tag" --repo "$repo_slug" >/dev/null 2>&1; then
  echo "release.sh: GitHub Release '$tag' already exists on $repo_slug" >&2
  exit 1
fi

echo "Verified V2 release tag $tag (commit $full, Cargo.toml $cargo_ver) for $repo_slug."

if [ "$dispatch" = "1" ]; then
  gh workflow run release.yml --repo "$repo_slug" --ref main -f "tag=$tag"
  echo "Dispatched .github/workflows/release.yml for $tag (publishes strictly as a prerelease)."
else
  echo "To build, dual-sign, attest, and publish prerelease $tag:"
  echo "  gh workflow run release.yml --repo $repo_slug --ref main -f tag=$tag"
  echo "After staging sign-off, promote via promote.yml:"
  echo "  gh workflow run promote.yml --repo $repo_slug --ref main -f tag=$tag -f decision_ref=D-<N> -f staging_signoff_ref=#<N> -f cutover_decision_ref=D-<N>"
fi
