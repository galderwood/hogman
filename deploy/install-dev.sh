#!/usr/bin/env bash
# Standalone side-by-side installer for Hogman Dev Client (`hogman-dev`, D-117).
#
#   curl -fsSL https://github.com/galderwood/hogman/releases/download/dev-latest/install-dev.sh | bash
#
# Security & isolation guarantees:
#   - UNSIGNED dev-only build (`dev-client`, non-prod). SHA-256 verifies download
#     integrity only — NOT cryptographic release provenance.
#   - Fetches strictly from `galderwood/hogman` GitHub prerelease tag `dev-latest`
#     (or explicit `--tag dev-*`, rejecting any non-`dev-*` tag fail-closed).
#     NEVER fetches `hogman.network/install.sh` or `/releases/latest`.
#   - Installs ONLY to `${HOGMAN_DEV_INSTALL_DIR:-$HOME/.local/bin}/hogman-dev`
#     (refuses any target path resolving to basename `hogman` or symlinks).
#   - Refuses to run if `HOGMAN_STATE_DIR` resolves to `~/.hogman` or any subpath
#     inside `~/.hogman` (or `$XDG_STATE_HOME/hogman`).
set -euo pipefail

DEFAULT_RELEASE_BASE_URL='https://github.com/galderwood/hogman/releases/download'
DEFAULT_TAG='dev-latest'
MAX_MANIFEST_BYTES=65536
MAX_ARCHIVE_BYTES=134217728
DOWNLOAD_MAX_ATTEMPTS=3

say() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install-dev.sh [--tag <dev-tag>] [--install-dir <dir>] [--check] [-h|--help]

Install the unsigned Hogman dev-client (`hogman-dev`, dev-only, non-prod) side-by-side
without touching production `hogman` or `~/.hogman`.

Options:
  --tag <dev-tag>       GitHub prerelease tag starting with `dev-` (default: dev-latest)
  --install-dir <dir>   Target directory for `hogman-dev` (default: $HOGMAN_DEV_INSTALL_DIR or $HOME/.local/bin)
  --bin-dir <dir>       Alias for --install-dir
  --check               Download and verify SHA-256 + archive integrity without installing
  -h, --help            Show this help message

Environment:
  HOGMAN_DEV_INSTALL_DIR       Override default install directory ($HOME/.local/bin)
  HOGMAN_DEV_RELEASE_BASE_URL  Override release download base URL (https://, or loopback http:// for offline tests)
EOF
}

warn "============================================================================"
warn "WARNING: Installing unsigned Hogman dev build (hogman-dev, dev-only, non-prod)."
warn "         SHA-256 verifies download integrity only, NOT cryptographic release"
warn "         provenance. Do NOT use for production pens or production state."
warn "============================================================================"

tag="$DEFAULT_TAG"
install_dir="${HOGMAN_DEV_INSTALL_DIR:-}"
check_only=0

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      [ $# -ge 2 ] || die "--tag requires a dev-* prerelease tag (e.g. dev-latest)"
      tag="$2"
      shift 2
      ;;
    --tag=*)
      tag="${1#--tag=}"
      shift
      ;;
    --install-dir|--bin-dir)
      [ $# -ge 2 ] || die "$1 requires a directory path"
      install_dir="$2"
      shift 2
      ;;
    --install-dir=*)
      install_dir="${1#--install-dir=}"
      shift
      ;;
    --bin-dir=*)
      install_dir="${1#--bin-dir=}"
      shift
      ;;
    --check)
      check_only=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (run with --help for usage)"
      ;;
  esac
done

# 1. Fail closed on non-`dev-*` tags (never allow prod tags or `latest`).
if ! [[ "$tag" =~ ^dev-[0-9A-Za-z][0-9A-Za-z._-]{0,63}$ ]] || [[ "$tag" == *..* ]]; then
  die "invalid --tag '$tag': install-dev.sh accepts ONLY prerelease tags matching dev-* (never 'latest' or production semver tags)"
fi

# 2. Validate release base URL (never hogman.network / hogpen.network / releases/latest;
#    strictly https://, except loopback http://127.0.0.1 / http://[::1] / http://localhost for offline tests).
release_base_url="${HOGMAN_DEV_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}"
release_base_url="${release_base_url%/}"
if [ -z "$release_base_url" ] || [[ "$release_base_url" == *$'\n'* ]] || [[ "$release_base_url" == *$'\r'* ]]; then
  die "HOGMAN_DEV_RELEASE_BASE_URL must be a non-empty single-line URL"
fi

base_lc="$(printf '%s' "$release_base_url" | tr '[:upper:]' '[:lower:]')"
if [[ "$base_lc" == *"/releases/latest"* ]] || [[ "$base_lc" == *"install.sh"* ]]; then
  die "refusing release base URL '$release_base_url': install-dev.sh never touches /releases/latest or prod install.sh"
fi

allow_loopback_http=0
case "$base_lc" in
  https://*)
    host_part="${base_lc#https://}"
    ;;
  http://127.0.0.1:*|http://127.0.0.1/*|http://127.0.0.1|http://\[::1\]:*|http://\[::1\]/*|http://\[::1\]|http://localhost:*|http://localhost/*|http://localhost)
    host_part="${base_lc#http://}"
    allow_loopback_http=1
    ;;
  *)
    die "HOGMAN_DEV_RELEASE_BASE_URL must use https:// (or loopback http://127.0.0.1 / [::1] / localhost for offline tests); got '$release_base_url'"
    ;;
esac

host_part="${host_part%%/*}"
host_part="${host_part##*@}"
if [[ "$host_part" == \[*\]* ]]; then
  host_only="${host_part#\[}"
  host_only="${host_only%%\]*}"
else
  host_only="${host_part%%:*}"
fi
host_only="${host_only%.}"
while [[ "$host_only" == *. ]]; do
  host_only="${host_only%.}"
done

case "$host_only" in
  hogman.network|*.hogman.network|hogpen.network|*.hogpen.network)
    die "refusing production host '$host_only' in HOGMAN_DEV_RELEASE_BASE_URL (install-dev.sh never contacts hogman.network or hogpen.network)"
    ;;
esac

# 3. Path normalization helper for fail-closed HOGMAN_STATE_DIR and target-name checks.
normalize_path() {
  local raw="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -I - "$raw" <<'PY'
import os, sys
raw = sys.argv[1]
abs_p = os.path.abspath(raw)
# Resolve deepest existing ancestor so symlinks (and macOS /var -> /private/var) match canonically.
cur = abs_p
tail = []
while not os.path.exists(cur):
    parent, name = os.path.split(cur)
    if parent == cur or not name:
        break
    tail.append(name)
    cur = parent
base = os.path.realpath(cur)
for part in reversed(tail):
    base = os.path.join(base, part)
print(os.path.normpath(base))
PY
  else
    # Pure shell fallback when python3 is absent.
    local p="$raw"
    case "$p" in
      /*) ;;
      *) p="$PWD/$p" ;;
    esac
    if [ -d "$p" ]; then
      (cd "$p" 2>/dev/null && pwd -P) || printf '%s\n' "$p"
    else
      local d b
      d="$(dirname "$p")"
      b="$(basename "$p")"
      if [ -d "$d" ]; then
        printf '%s/%s\n' "$(cd "$d" 2>/dev/null && pwd -P)" "$b"
      else
        printf '%s\n' "$p"
      fi
    fi
  fi
}

is_same_or_subpath() {
  local cand="$1"
  local root="$2"
  if [ "$(uname -s)" = "Darwin" ]; then
    cand="$(printf '%s' "$cand" | tr '[:upper:]' '[:lower:]')"
    root="$(printf '%s' "$root" | tr '[:upper:]' '[:lower:]')"
  fi
  [ "$cand" = "$root" ] || [[ "$cand" == "$root/"* ]]
}

# 4. Refuse to run if HOGMAN_STATE_DIR resolves to ~/.hogman (or inside ~/.hogman / $XDG_STATE_HOME/hogman).
if [ -n "${HOGMAN_STATE_DIR:-}" ]; then
  case "$HOGMAN_STATE_DIR" in
    "~/.hogman"|"~/.hogman/"*)
      die "refusing to run install-dev.sh with production HOGMAN_STATE_DIR='$HOGMAN_STATE_DIR' (use ~/.hogman-dev or unset HOGMAN_STATE_DIR)"
      ;;
  esac
  norm_state="$(normalize_path "$HOGMAN_STATE_DIR")"
  if [ -n "${HOME:-}" ]; then
    norm_prod_home="$(normalize_path "$HOME/.hogman")"
    if is_same_or_subpath "$norm_state" "$norm_prod_home"; then
      die "refusing to run install-dev.sh with production HOGMAN_STATE_DIR='$HOGMAN_STATE_DIR' (resolves inside '$HOME/.hogman'; use ~/.hogman-dev or unset HOGMAN_STATE_DIR)"
    fi
  fi
  if [ -n "${XDG_STATE_HOME:-}" ]; then
    norm_prod_xdg="$(normalize_path "$XDG_STATE_HOME/hogman")"
    if is_same_or_subpath "$norm_state" "$norm_prod_xdg"; then
      die "refusing to run install-dev.sh with production HOGMAN_STATE_DIR='$HOGMAN_STATE_DIR' (resolves inside '$XDG_STATE_HOME/hogman'; use '$XDG_STATE_HOME/hogman-dev' or unset HOGMAN_STATE_DIR)"
    fi
  fi
fi

# 5. Validate install directory and target binary path (`.../hogman-dev`, NEVER `hogman`).
if [ -z "$install_dir" ]; then
  [ -n "${HOME:-}" ] || die "HOME is not set; pass --install-dir <dir> or set HOGMAN_DEV_INSTALL_DIR"
  install_dir="$HOME/.local/bin"
fi
if [[ "$install_dir" == *$'\n'* ]] || [[ "$install_dir" == *$'\r'* ]]; then
  die "install directory contains invalid control characters"
fi
while [ "$install_dir" != "/" ] && [[ "$install_dir" == */ ]]; do
  install_dir="${install_dir%/}"
done

# Reject if caller passed a path ending in `/hogman` (or pointing at a file named `hogman`).
if [ "$(basename "$install_dir")" = "hogman" ] && [ -e "$install_dir" ] && [ ! -d "$install_dir" ]; then
  die "refusing install path '$install_dir': target resolves to a file named 'hogman'"
fi
target_bin="${install_dir}/hogman-dev"

check_install_paths() {
  if [ -L "$install_dir" ]; then
    die "refusing to install into symlink directory: $install_dir"
  fi
  if [ -e "$install_dir" ] && [ ! -d "$install_dir" ]; then
    die "install directory exists and is not a directory: $install_dir"
  fi
  if [ -L "$target_bin" ]; then
    die "refusing to overwrite symlink target binary: $target_bin"
  fi
  if [ -d "$target_bin" ]; then
    die "target path is a directory: $target_bin"
  fi
  local resolved_target
  resolved_target="$(normalize_path "$target_bin")"
  if [ "$(basename "$resolved_target")" = "hogman" ]; then
    die "refusing target path '$target_bin': resolves to production binary name 'hogman'"
  fi
  if [ "$(basename "$resolved_target")" != "hogman-dev" ]; then
    die "refusing target path '$target_bin': resolved basename must be 'hogman-dev'"
  fi
}

check_install_paths

# 6. Detect platform target triple.
case "$(uname -s)" in
  Darwin) os="darwin" ;;
  Linux)  os="linux" ;;
  *) die "unsupported operating system '$(uname -s)' (install-dev.sh supports macOS and Linux)" ;;
esac

case "$(uname -m)" in
  arm64|aarch64) arch="aarch64" ;;
  x86_64|amd64)  arch="x86_64" ;;
  *) die "unsupported CPU architecture '$(uname -m)' (install-dev.sh supports arm64 and x86_64)" ;;
esac

if [ "$os" = "darwin" ]; then
  target="${arch}-apple-darwin"
else
  target="${arch}-unknown-linux-musl"
fi

command -v curl >/dev/null 2>&1 || die "curl is required to download hogman-dev"
command -v tar >/dev/null 2>&1 || die "tar is required to unpack hogman-dev archive"

if command -v sha256sum >/dev/null 2>&1; then
  sha256_file() {
    local out
    out="$(sha256sum "$1")" || return 1
    printf '%s\n' "${out%% *}" | tr '[:upper:]' '[:lower:]'
  }
elif command -v shasum >/dev/null 2>&1; then
  sha256_file() {
    local out
    out="$(shasum -a 256 "$1")" || return 1
    printf '%s\n' "${out%% *}" | tr '[:upper:]' '[:lower:]'
  }
else
  die "sha256sum or shasum is required to verify hogman-dev download integrity"
fi

file_size_bytes() {
  wc -c < "$1" | tr -d ' \t\r\n'
}

_tmp=""
_stage_bin=""
_cleanup() {
  if [ -n "${_stage_bin:-}" ]; then
    rm -f "$_stage_bin" 2>/dev/null || true
    _stage_bin=""
  fi
  if [ -n "${_tmp:-}" ]; then
    rm -rf "$_tmp" 2>/dev/null || true
    _tmp=""
  fi
}
trap '_cleanup' EXIT
trap 'trap - EXIT; _cleanup; exit 130' INT
trap 'trap - EXIT; _cleanup; exit 143' TERM

curl_fetch_bounded() {
  local url="$1" dest="$2" max_bytes="$3" timeout="$4"
  local attempt=1
  local proto_flag='=https'
  local tls_args=(--tlsv1.2)
  if [ "$allow_loopback_http" = "1" ]; then
    proto_flag='=http'
    tls_args=()
  fi
  while [ "$attempt" -le "$DOWNLOAD_MAX_ATTEMPTS" ]; do
    rm -f "$dest"
    local rc=0 http_code=""
    http_code="$(curl -fsSL \
      ${tls_args[@]+"${tls_args[@]}"} --proto "$proto_flag" --proto-redir "$proto_flag" \
      --max-redirs 5 --connect-timeout 15 --max-time "$timeout" \
      --max-filesize "$max_bytes" \
      -w '%{http_code}' \
      "$url" -o "$dest")" || rc=$?
    if [ "$rc" -eq 0 ]; then
      [ -f "$dest" ] || return 1
      local sz
      sz="$(file_size_bytes "$dest")"
      [ -n "$sz" ] && [ "$sz" -gt 0 ] && [ "$sz" -le "$max_bytes" ] || return 2
      return 0
    fi
    rm -f "$dest"
    if [ "$rc" -eq 63 ]; then
      return 1
    fi
    if [ "$rc" -eq 22 ]; then
      case "${http_code:-}" in
        408|429|5[0-9][0-9]) ;;
        *) return 1 ;;
      esac
    fi
    if [ "$attempt" -ge "$DOWNLOAD_MAX_ATTEMPTS" ]; then
      return 1
    fi
    sleep "$attempt"
    attempt=$((attempt + 1))
  done
  return 1
}

extract_expected_sha256() {
  local manifest="$1" asset="$2"
  LC_ALL=C awk -v f="$asset" '
    {
      sub(/\r$/, "")
      if (length($0) > 66) {
        d = substr($0, 1, 64)
        sep = substr($0, 65, 1)
        mode = substr($0, 66, 1)
        if (d ~ /^[0-9a-fA-F]+$/ && sep == " " && (mode == " " || mode == "*")) {
          name = substr($0, 67)
          if (name == f) {
            count++
            found = tolower(d)
          }
        }
      }
    }
    END {
      if (count == 1) print found
      else if (count > 1) exit 9
      else exit 8
    }
  ' "$manifest"
}

umask 077
_tmp="$(mktemp -d "${TMPDIR:-/tmp}/hogman-dev-install.XXXXXX")" || die "failed creating temporary staging directory"
chmod 0700 "$_tmp"

download_base="${release_base_url}/${tag}"
archive_name="hogman-dev-${target}.tar.gz"

say "Fetching unsigned hogman-dev (${tag}, ${target}) from ${download_base}"

# 7. Download hogman-dev-SHA256SUMS and locate expected archive checksum.
curl_fetch_bounded "${download_base}/hogman-dev-SHA256SUMS" "$_tmp/hogman-dev-SHA256SUMS" "$MAX_MANIFEST_BYTES" 60 \
  || die "failed downloading hogman-dev-SHA256SUMS from ${download_base}"

rc=0
expected_sha="$(extract_expected_sha256 "$_tmp/hogman-dev-SHA256SUMS" "$archive_name")" || rc=$?
if [ "$rc" -eq 9 ]; then
  die "hogman-dev-SHA256SUMS lists ${archive_name} more than once; refusing install"
elif [ "$rc" -ne 0 ] || [ -z "$expected_sha" ]; then
  die "prerelease ${tag} does not list ${archive_name} in hogman-dev-SHA256SUMS"
fi

# 8. Download and verify archive SHA-256 BEFORE extracting anything.
archive_path="$_tmp/$archive_name"
curl_fetch_bounded "${download_base}/${archive_name}" "$archive_path" "$MAX_ARCHIVE_BYTES" 300 \
  || die "failed downloading ${archive_name} from ${download_base}"

actual_sha="$(sha256_file "$archive_path")" || die "failed computing SHA-256 of ${archive_name}"
if [ "$actual_sha" != "$expected_sha" ]; then
  die "SHA-256 mismatch for ${archive_name} (expected ${expected_sha}, got ${actual_sha}); refusing install"
fi
say "  verified: ${archive_name} SHA-256 matches hogman-dev-SHA256SUMS (download integrity only)"

# 9. Inspect tarball contents strictly before extracting (single `hogman-dev` entry only, no traversal).
tar_entries="$(tar -tzf "$archive_path")" || die "failed listing ${archive_name}"
case "$tar_entries" in
  "hogman-dev"|"./hogman-dev") ;;
  *)
    die "refusing unexpected archive entries in ${archive_name} (expected single 'hogman-dev' entry)"
    ;;
esac

extract_dir="$_tmp/extract"
mkdir -p "$extract_dir"
chmod 0700 "$extract_dir"
tar -xzf "$archive_path" -C "$extract_dir" || die "failed extracting ${archive_name}"

extracted_bin="$extract_dir/hogman-dev"
if [ -L "$extracted_bin" ] || [ ! -f "$extracted_bin" ]; then
  die "extracted hogman-dev is missing or is not a regular file"
fi
extracted_size="$(file_size_bytes "$extracted_bin")"
[ -n "$extracted_size" ] && [ "$extracted_size" -gt 0 ] || die "extracted hogman-dev binary is empty"
chmod 0755 "$extracted_bin"

if [ "$check_only" = "1" ]; then
  say "OK (--check): verified ${archive_name} (sha256=${actual_sha}) and regular 'hogman-dev' payload; no files installed."
  exit 0
fi

# 10. Atomically install into `${install_dir}/hogman-dev` (0755) without touching prod `hogman`.
check_install_paths
if [ ! -e "$install_dir" ]; then
  (umask 022 && mkdir -p "$install_dir" && chmod 0755 "$install_dir") \
    || die "could not create install directory: $install_dir"
fi
check_install_paths

_stage_bin="$(mktemp "${install_dir}/.hogman-dev.tmp.XXXXXX")" || die "failed staging binary in ${install_dir}"
cp "$extracted_bin" "$_stage_bin" || die "failed copying hogman-dev to staging path"
chmod 0755 "$_stage_bin" || die "failed setting executable permissions (0755) on hogman-dev"
check_install_paths
mv -f "$_stage_bin" "$target_bin" || die "failed atomically installing ${target_bin}"
_stage_bin=""

say "Installed unsigned hogman-dev (${tag}) to: ${target_bin}"
say "  State dir: ~/.hogman-dev (isolated from production ~/.hogman)"
say "  Verify:    ${target_bin} --version"
