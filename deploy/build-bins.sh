#!/usr/bin/env bash
# Compile Hogman's open-source binaries: the join client for every platform,
# plus the registrar for Linux (amd64, arm64). Needs Docker.
#
#   deploy/build-bins.sh <source-dir> <out-dir>
#
# <source-dir> holds core/join and core/registrar (a checkout, or an extracted
# git archive). Writes <out-dir>/{join,registrar}.
# Run by the GitHub build workflow (.github/workflows/build.yml) and for local
# compilation checks. Releases only publish attested builds from build.yml.
set -euo pipefail
src="$(cd "$1" && pwd)"
out="$2"
mkdir -p "$out/join" "$out/registrar"
out="$(cd "$out" && pwd)"

GO_IMAGE="golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

version="${VERSION:-}"
if [ -z "$version" ] && git -C "$src" rev-parse --verify HEAD >/dev/null 2>&1; then
  full="$(git -C "$src" rev-parse 'HEAD^{commit}')"
  commit_date="$(TZ=UTC git -C "$src" show -s --format=%cd --date=format-local:%Y.%m.%d "$full")"
  version="$commit_date-${full:0:7}"
fi
version="${version:-dev}"

echo "building the join tool (6 platforms, version $version) and the registrar (linux amd64, arm64)..."

# Compile both binaries sequentially in the pinned Go container sharing
# hogman-gomod and hogman-gocache (no concurrent writers to shared volumes, no
# CPU/RAM oversubscription). core/join keeps tailnetlock enabled for Pen Lock
# clients, while core/registrar continues to omit it via ts_omit_tailnetlock.
JOIN_TS_TAGS="$(tr -d '\r\n' < "$src/core/join/build-tags.txt")"
REGISTRAR_TS_TAGS="$(tr -d '\r\n' < "$src/core/registrar/build-tags.txt")"
[[ "$JOIN_TS_TAGS" =~ ^[a-z0-9_,]+$ ]] || { echo "invalid core/join/build-tags.txt" >&2; exit 1; }
[[ "$REGISTRAR_TS_TAGS" =~ ^[a-z0-9_,]+$ ]] || { echo "invalid core/registrar/build-tags.txt" >&2; exit 1; }
for tags_name in JOIN_TS_TAGS REGISTRAR_TS_TAGS; do
  val="${!tags_name}"
  [[ ",$val," == *",ts_omit_peerapiserver,"* ]] || { echo "$tags_name missing ts_omit_peerapiserver" >&2; exit 1; }
  [[ ",$val," == *",ts_omit_logtail,"* ]] || { echo "$tags_name missing ts_omit_logtail" >&2; exit 1; }
done
[[ ",$JOIN_TS_TAGS," != *",ts_omit_tailnetlock,"* ]] || { echo "core/join/build-tags.txt must not omit tailnetlock" >&2; exit 1; }
[[ ",$REGISTRAR_TS_TAGS," == *",ts_omit_tailnetlock,"* ]] || { echo "core/registrar/build-tags.txt must omit tailnetlock" >&2; exit 1; }

run_go_build() {
  local label="$1" mod_dir="$2" out_dir="$3" goflags="$4" script="$5"
  local t0=$SECONDS
  echo "  -> $label..."
  docker run --rm \
    -v "$mod_dir:/src:ro" \
    -v "$out_dir:/out" \
    -w /src \
    -e "GOFLAGS=$goflags" \
    -e "HOGMAN_VERIFY_BUILD_TAGS=1" \
    -e "VERSION=$version" \
    -e "HOST_UID=$HOST_UID" \
    -e "HOST_GID=$HOST_GID" \
    -v hogman-gomod:/go/pkg/mod \
    -v hogman-gocache:/root/.cache/go-build \
    "$GO_IMAGE" sh -c "set -eu
$script
if [ \"\$HOST_UID\" != 0 ]; then
  chown -R \"\$HOST_UID:\$HOST_GID\" /out
fi"
  echo "  <- $label ($((SECONDS - t0))s)"
}

run_go_build "core/join" "$src/core" "$out/join" "-tags=$JOIN_TS_TAGS -trimpath" '
  CGO_ENABLED=0 go vet ./internal/... ./join/...
  test_out="$(CGO_ENABLED=0 go test ./internal/... ./join/... 2>&1)" || { printf "%s\n" "$test_out" >&2; exit 1; }
  rm -f /out/hogman-* /out/SHA256SUMS
  for t in Linux-x86_64:linux/amd64 Linux-aarch64:linux/arm64 \
           Darwin-arm64:darwin/arm64 Darwin-x86_64:darwin/amd64 \
           windows-amd64.exe:windows/amd64 windows-arm64.exe:windows/arm64; do
    name=${t%%:*}; plat=${t#*:}
    GOOS=${plat%/*} GOARCH=${plat#*/} CGO_ENABLED=0 \
      go build -ldflags="-s -w -X main.version=$VERSION" -o "/out/hogman-$name" ./join
  done
  (cd /out && sha256sum hogman-* > SHA256SUMS)
'

run_go_build "core/registrar" "$src/core" "$out/registrar" "-tags=$REGISTRAR_TS_TAGS -trimpath" '
  CGO_ENABLED=0 go vet ./internal/... ./registrar/...
  test_out="$(CGO_ENABLED=0 go test ./internal/... ./registrar/... 2>&1)" || { printf "%s\n" "$test_out" >&2; exit 1; }
  for a in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -ldflags="-s -w" -o "/out/registrar-linux-$a" ./registrar
  done
'
