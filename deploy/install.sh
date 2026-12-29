#!/bin/sh
# Install Hogman (single-binary hogman) on macOS or Linux without sudo.
#
#   curl -fsSL https://hogman.network/install.sh | sh
#
# Flags:
#   --version <tag>    Install a specific V2 release or prerelease tag (e.g. v0.2.1)
#   --bin-dir <dir>    Install directory (default: $HOME/.local/bin)
#   --no-path          Do not update shell startup files (~/.zshrc, ~/.bash_profile, ~/.bash_login, ~/.bashrc, ~/.profile)
#   -h, --help         Show this help text
#
# Security boundary:
#   Downloads strictly over HTTPS from GitHub Releases and verifies:
#     1. Domain-separated Ed25519 release signature (`hogman-client-release-v2\n || hogman-SHA256SUMS`)
#        against the pinned release public key (OpenSSL 3+ or stock macOS JXA RFC 8032 verifier).
#     2. On default `latest` installs, domain-separated Ed25519 promotion signature
#        (`hogman-client-promote-v2\n || hogman-PROMOTION`) against the dedicated pinned promotion
#        public key, binding `sha256sums_sha256`, `version`, and `serial` to `hogman-SHA256SUMS`.
#     3. Binary SHA-256 against the verified manifest before legacy cutover and atomic replacement.
#   Once installed, `hogman update` enforces strict AND dual Ed25519 + FIPS 204 ML-DSA-87
#   verification plus monotonic serial anti-rollback.
set -eu

HOGMAN_RELEASES_BASE_URL='https://github.com/galderwood/hogman/releases'

# Pinned Ed25519 release signing public keyring (must match
# crates/hogman-cli/src/update/verifier.rs PINNED_ED25519_SPKI_B64).
HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAr8KUkcvnezl/nkTO/zIih1byfLYN62hNhtI0lQzUN3g=
-----END PUBLIC KEY-----'

# Pinned dedicated Ed25519 promotion signing public keyring (R2-C1, must match
# crates/hogman-cli/src/update/verifier.rs PINNED_PROMOTION_ED25519_SPKI_B64).
HOGMAN_PROMOTION_ED25519_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA6+VEVk2P1lbb5HmcLgP561jHhy7EfnVNdAKri0hrw58=
-----END PUBLIC KEY-----'

MAX_MANIFEST_BYTES=262144
MAX_PROMOTION_BYTES=16384
MAX_SIG_BYTES=16384
MAX_BINARY_BYTES=134217728
DOWNLOAD_MAX_ATTEMPTS=3
DOWNLOAD_SPEED_LIMIT=65536
DOWNLOAD_SPEED_TIME=10
BOOTOUT_WAIT_ATTEMPTS=25
BOOTOUT_WAIT_INTERVAL=0.2

say() { printf '%s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install.sh [--version <tag>] [--bin-dir <dir>] [--no-path] [-h|--help]

Install Hogman into $HOME/.local/bin without sudo.

Options:
  --version <tag>    Install an explicit V2 release or prerelease tag (e.g. v0.2.1)
  --bin-dir <dir>    Target install directory (default: $HOME/.local/bin)
  --no-path          Skip adding the install directory to your shell rc file
  -h, --help         Show this help message
EOF
}

_NL='
'
_CR="$(printf '\r')"

valid_version_tag() {
  _vt="$1"
  [ -n "$_vt" ] || return 1
  [ "${#_vt}" -le 64 ] || return 1
  case "$_vt" in
    *..*|*"$_CR"*|*"$_NL"*) return 1 ;;
  esac
  # Avoid {m,n} regex quantifiers for mawk 1.3.4 portability; [0-9][0-9]? == [0-9]{1,2}.
  printf '%s\n' "$_vt" | LC_ALL=C awk '
    NR == 1 && /^v[0-9][0-9]?\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/ { ok = 1 }
    END { exit (ok == 1 && NR == 1 ? 0 : 1) }
  '
}

validate_bin_dir_arg() {
  _bd="$1"
  [ -n "$_bd" ] || die "--bin-dir requires a non-empty directory path"
  case "$_bd" in
    *"$_CR"*|*"$_NL"*) die "--bin-dir contains invalid control characters" ;;
  esac
}

# Parse CLI flags.
version_tag=""
bin_dir=""
no_path=0
legacy_server_flag=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version requires a release tag (e.g. v0.2.1)"
      version_tag="$2"
      shift 2
      ;;
    --version=*)
      version_tag="${1#--version=}"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || die "--bin-dir requires a directory path"
      bin_dir="$2"
      shift 2
      ;;
    --bin-dir=*)
      bin_dir="${1#--bin-dir=}"
      shift
      ;;
    --no-path)
      no_path=1
      shift
      ;;
    --server)
      legacy_server_flag=1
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

if [ "$legacy_server_flag" = "1" ]; then
  say "note: --server is no longer needed; hosting is now built into the single hogman binary."
fi

if [ -n "$version_tag" ]; then
  valid_version_tag "$version_tag" || die "invalid --version '$version_tag' (expected V2 SemVer tag like v0.2.1 or v0.2.1-rc.1)"
fi

if [ -z "$bin_dir" ]; then
  [ -n "${HOME:-}" ] || die "HOME is not set; pass --bin-dir <dir> explicitly"
  bin_dir="$HOME/.local/bin"
else
  validate_bin_dir_arg "$bin_dir"
fi

# Strip trailing slashes (except root '/').
while [ "$bin_dir" != "/" ]; do
  case "$bin_dir" in
    */) bin_dir="${bin_dir%/}" ;;
    *) break ;;
  esac
done

# Detect platform and CPU architecture.
case "$(uname -s)" in
  Darwin) os="darwin" ;;
  Linux)  os="linux" ;;
  *) die "unsupported operating system '$(uname -s)' (Hogman install.sh supports macOS and Linux)" ;;
esac

case "$(uname -m)" in
  arm64|aarch64) arch="arm64" ;;
  x86_64|amd64)  arch="amd64" ;;
  *) die "unsupported CPU architecture '$(uname -m)' (Hogman ships arm64 and amd64 binaries)" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required to download Hogman"

if command -v sha256sum >/dev/null 2>&1; then
  sha256_file() {
    _sum_out="$(sha256sum "$1")" || return 1
    printf '%s\n' "${_sum_out%% *}" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
  }
elif command -v shasum >/dev/null 2>&1; then
  sha256_file() {
    _sum_out="$(shasum -a 256 "$1")" || return 1
    printf '%s\n' "${_sum_out%% *}" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
  }
else
  die "sha256sum or shasum is required to verify downloaded binaries"
fi

file_size_bytes() {
  wc -c < "$1" | tr -d ' \t\r\n'
}

_tmp=""
_stage_cli=""
_cleanup() {
  if [ -n "${_stage_cli:-}" ]; then
    rm -f "$_stage_cli" 2>/dev/null || true
    _stage_cli=""
  fi
  if [ -n "${_tmp:-}" ]; then
    rm -rf "$_tmp" 2>/dev/null || true
    _tmp=""
  fi
}

trap '_cleanup' EXIT
trap 'trap - EXIT; _cleanup; exit 130' INT
trap 'trap - EXIT; _cleanup; exit 143' TERM

# Refuse symlink target directory or symlink target/legacy binaries up front.
check_target_paths() {
  if [ -L "$bin_dir" ]; then
    die "refusing to install into symlink directory: $bin_dir"
  fi
  if [ -e "$bin_dir" ] && [ ! -d "$bin_dir" ]; then
    die "install path exists and is not a directory: $bin_dir"
  fi
  if [ -L "$bin_dir/hogman" ]; then
    die "refusing to overwrite symlink binary: $bin_dir/hogman"
  fi
  if [ -d "$bin_dir/hogman" ]; then
    die "target path is a directory: $bin_dir/hogman"
  fi
  if [ -L "$bin_dir/hogman-hostd" ]; then
    die "refusing to remove symlink legacy binary: $bin_dir/hogman-hostd"
  fi
  if [ -d "$bin_dir/hogman-hostd" ]; then
    die "legacy binary path is a directory: $bin_dir/hogman-hostd"
  fi
}

check_target_paths

curl_fetch_bounded() {
  _cf_url="$1"
  _cf_dest="$2"
  _cf_max="$3"
  _cf_timeout="$4"
  _cf_progress="${5:-0}"
  _cf_attempt=1
  while [ "$_cf_attempt" -le "$DOWNLOAD_MAX_ATTEMPTS" ]; do
    rm -f "$_cf_dest"
    _cf_rc=0
    if [ "$_cf_progress" = "1" ] && [ -t 2 ] && [ "${TERM:-}" != "dumb" ]; then
      _cf_http="$(curl -fL --progress-bar \
        --tlsv1.2 --proto '=https' --proto-redir '=https' \
        --max-redirs 5 --connect-timeout 15 --max-time "$_cf_timeout" \
        --speed-limit "$DOWNLOAD_SPEED_LIMIT" --speed-time "$DOWNLOAD_SPEED_TIME" \
        --max-filesize "$_cf_max" \
        -w '%{http_code}' \
        "$_cf_url" -o "$_cf_dest")" || _cf_rc=$?
    else
      _cf_http="$(curl -fsSL \
        --tlsv1.2 --proto '=https' --proto-redir '=https' \
        --max-redirs 5 --connect-timeout 15 --max-time "$_cf_timeout" \
        --speed-limit "$DOWNLOAD_SPEED_LIMIT" --speed-time "$DOWNLOAD_SPEED_TIME" \
        --max-filesize "$_cf_max" \
        -w '%{http_code}' \
        "$_cf_url" -o "$_cf_dest")" || _cf_rc=$?
    fi
    if [ "$_cf_rc" -eq 0 ]; then
      [ -f "$_cf_dest" ] || return 1
      _cf_sz="$(file_size_bytes "$_cf_dest")"
      [ -n "$_cf_sz" ] && [ "$_cf_sz" -gt 0 ] && [ "$_cf_sz" -le "$_cf_max" ] || return 2
      return 0
    fi
    rm -f "$_cf_dest"
    # Never retry oversize responses (exit 63) or non-transient HTTP 4xx errors.
    if [ "$_cf_rc" -eq 63 ]; then
      return 1
    fi
    if [ "$_cf_rc" -eq 22 ]; then
      case "${_cf_http:-}" in
        408|429|5[0-9][0-9]) ;;
        *) return 1 ;;
      esac
    fi
    if [ "$_cf_attempt" -ge "$DOWNLOAD_MAX_ATTEMPTS" ]; then
      return 1
    fi
    printf '  download stalled or interrupted (attempt %s/%s); retrying with a fresh connection...\n' \
      "$_cf_attempt" "$DOWNLOAD_MAX_ATTEMPTS" >&2
    sleep "$_cf_attempt"
    _cf_attempt=$((_cf_attempt + 1))
  done
  return 1
}

decode_base64_stdin() {
  if command -v openssl >/dev/null 2>&1; then
    openssl base64 -d
  elif [ -x /usr/bin/openssl ]; then
    /usr/bin/openssl base64 -d
  elif [ "$os" = "darwin" ] && [ -x /usr/bin/base64 ]; then
    /usr/bin/base64 -D
  else
    base64 -d
  fi
}

# Verify an Ed25519 signature over an exact payload file against a PEM keyring.
# Caller passes an isolated empty key directory so release and promotion keys never mix.
verify_ed25519_payload() {
  _v_payload="$1"
  _v_sig="$2"
  _v_pem="$3"
  _v_kdir="$4"

  _v_sig_len="$(file_size_bytes "$_v_sig")"
  [ "$_v_sig_len" = "64" ] || return 1

  rm -rf "$_v_kdir"
  mkdir -p "$_v_kdir"
  chmod 0700 "$_v_kdir"

  _key_count="$(printf '%s\n' "$_v_pem" | awk -v d="$_v_kdir" '
    /^-----BEGIN PUBLIC KEY-----$/ { in_blk=1; n++; f=d "/key-" n ".pem"; print > f; next }
    in_blk { print >> f }
    /^-----END PUBLIC KEY-----$/ { in_blk=0; close(f) }
    END { print n+0 }
  ')" || return 1
  [ "${_key_count:-0}" -gt 0 ] || return 1

  # Primary path: OpenSSL 3+ native Ed25519 verification (Linux and Homebrew macOS).
  if command -v openssl >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    for _kf in "$_v_kdir"/key-*.pem; do
      [ -f "$_kf" ] || continue
      if openssl pkeyutl -verify -pubin -inkey "$_kf" -rawin -in "$_v_payload" -sigfile "$_v_sig" >/dev/null 2>&1; then
        return 0
      fi
    done
    return 1
  fi

  # Fallback for stock macOS (LibreSSL lacks pkeyutl -rawin): RFC 8032 §5.1.7
  # Ed25519 verification using /usr/bin/shasum -a 512 and JavaScriptCore BigInt via osascript.
  if [ "$os" = "darwin" ] && [ -x /usr/bin/osascript ] && [ -x /usr/bin/shasum ]; then
    _sig_hex="$(od -An -tx1 "$_v_sig" | tr -d ' \t\r\n')"
    [ "${#_sig_hex}" = "128" ] || return 1
    dd if="$_v_sig" of="$_v_kdir/sig_r" bs=1 count=32 2>/dev/null || return 1
    for _kf in "$_v_kdir"/key-*.pem; do
      [ -f "$_kf" ] || continue
      sed -e '/^-----BEGIN /d' -e '/^-----END /d' "$_kf" | decode_base64_stdin > "$_v_kdir/pub.der" 2>/dev/null || continue
      _der_hex="$(od -An -tx1 "$_v_kdir/pub.der" | tr -d ' \t\r\n')"
      case "$_der_hex" in
        302a300506032b6570032100*) ;;
        *) continue ;;
      esac
      [ "${#_der_hex}" = "88" ] || continue
      _pub_hex="${_der_hex#302a300506032b6570032100}"
      dd if="$_v_kdir/pub.der" of="$_v_kdir/pub_raw" bs=1 skip=12 count=32 2>/dev/null || continue
      _h_out="$(cat "$_v_kdir/sig_r" "$_v_kdir/pub_raw" "$_v_payload" | /usr/bin/shasum -a 512)" || continue
      _h_hex="$(printf '%s' "${_h_out%% *}" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
      _jxa_res="$(/usr/bin/osascript -l JavaScript - "$_pub_hex" "$_sig_hex" "$_h_hex" <<'JXAEOF' 2>/dev/null
function run(argv) {
  const pubHex = argv[0], sigHex = argv[1], hHex = argv[2];
  const p = (1n << 255n) - 19n;
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const mod = x => ((x % p) + p) % p;
  const pow = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; } return r; };
  const inv = x => pow(x, p - 2n);
  const d = mod(-121665n * inv(121666n));
  const sqrtM1 = pow(2n, (p - 1n) >> 2n);
  const hexBytes = s => { const a = []; for (let i = 0; i < s.length; i += 2) a.push(parseInt(s.slice(i, i + 2), 16)); return a; };
  const leInt = b => { let r = 0n; for (let i = b.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(b[i]); return r; };
  const dec = b => {
    if (b.length !== 32) return null;
    const sign = (b[31] >> 7) & 1;
    const c = b.slice(); c[31] &= 0x7f;
    const y = leInt(c);
    if (y >= p) return null;
    const y2 = mod(y * y), u = mod(y2 - 1n), v = mod(d * y2 + 1n);
    const v3 = mod(v * v * v), v7 = mod(v3 * v3 * v);
    let x = mod(u * v3 * pow(mod(u * v7), (p - 5n) >> 3n));
    const vx2 = mod(v * x * x);
    if (vx2 === mod(-u)) x = mod(x * sqrtM1);
    else if (vx2 !== u) return null;
    if (x === 0n && sign === 1) return null;
    if (Number(x & 1n) !== sign) x = mod(-x);
    return [x, y, 1n, mod(x * y)];
  };
  const add = (P, Q) => {
    const A = mod((P[1] - P[0]) * (Q[1] - Q[0])), B = mod((P[1] + P[0]) * (Q[1] + Q[0]));
    const C = mod(2n * P[3] * Q[3] * d), D = mod(2n * P[2] * Q[2]);
    const E = mod(B - A), F = mod(D - C), G = mod(D + C), H = mod(B + A);
    return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
  };
  const mul = (P, k) => { let R = [0n, 1n, 1n, 0n], Q = P; while (k > 0n) { if (k & 1n) R = add(R, Q); Q = add(Q, Q); k >>= 1n; } return R; };
  const eq = (P, Q) => mod(P[0] * Q[2]) === mod(Q[0] * P[2]) && mod(P[1] * Q[2]) === mod(Q[1] * P[2]);
  const By = mod(4n * inv(5n)), Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
  const B = [Bx, By, 1n, mod(Bx * By)];
  const pub = hexBytes(pubHex), sig = hexBytes(sigHex), h = hexBytes(hHex);
  if (pub.length !== 32 || sig.length !== 64 || h.length !== 64) return "BAD";
  const A = dec(pub), R = dec(sig.slice(0, 32)), S = leInt(sig.slice(32, 64));
  if (!A || !R || S >= L) return "BAD";
  const k = leInt(h) % L;
  return eq(mul(B, S), add(R, mul(A, k))) ? "OK" : "BAD";
}
JXAEOF
)" || continue
      if [ "$_jxa_res" = "OK" ]; then
        return 0
      fi
    done
    return 1
  fi

  return 2
}

# Strictly parse `# hogman-release-version:` and `# hogman-release-serial:` from verified manifest.
parse_manifest_headers() {
  _pm_file="$1"
  LC_ALL=C awk '
    {
      sub(/\r$/, "")
      if (index($0, "# hogman-release-version: ") == 1) {
        if (ver_seen) exit 11
        ver_seen = 1
        ver = substr($0, 27)
        if (ver !~ /^[0-9][0-9]?\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/ || index(ver, "..") > 0) exit 12
      } else if (index($0, "# hogman-release-serial: ") == 1) {
        if (ser_seen) exit 13
        ser_seen = 1
        ser = substr($0, 26)
        if (ser !~ /^[1-9][0-9]*$/) exit 14
      } else if (substr($0, 1, 1) == "#") {
        exit 15
      }
    }
    END {
      if (!ver_seen || !ser_seen) exit 16
      print ver " " ser
    }
  ' "$_pm_file"
}

# Strictly extract expected SHA-256 for one asset from verified hogman-SHA256SUMS (mawk-safe).
extract_expected_sha256() {
  _es_file="$1"
  _es_asset="$2"
  LC_ALL=C awk -v f="$_es_asset" '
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
  ' "$_es_file"
}

# Strictly parse and validate canonical LF `hogman-PROMOTION` (7 lines, zero CR/control bytes, zero dupes).
parse_promotion_statement() {
  _pp_file="$1"
  # Must end in LF (0x0a) and contain only printable ASCII (0x20..0x7e) plus LF (0x0a).
  _last_hex="$(tail -c 1 "$_pp_file" | od -An -tx1 | tr -d ' \t\r\n')"
  [ "$_last_hex" = "0a" ] || return 1
  _bad_bytes="$(LC_ALL=C tr -d '\012\040-\176' < "$_pp_file" | wc -c | tr -d ' \t\r\n')"
  [ "$_bad_bytes" = "0" ] || return 1
  LC_ALL=C awk '
    NR == 1 {
      if ($0 != "hogman-client-promote-v2") exit 21
      next
    }
    {
      if ($0 ~ /[ \t\r\n\f\v]/) exit 22
      eq = index($0, "=")
      if (eq <= 1) exit 23
      k = substr($0, 1, eq - 1)
      v = substr($0, eq + 1)
      if (length(v) == 0) exit 24
      if (k in seen) exit 25
      seen[k] = 1
      vals[k] = v
    }
    END {
      if (NR != 7) exit 26
      if (!("version" in seen) || !("serial" in seen) || !("sha256sums_sha256" in seen) ||
          !("decision_ref" in seen) || !("staging_signoff_ref" in seen) || !("cutover_decision_ref" in seen)) {
        exit 27
      }
      if (vals["version"] !~ /^v[0-9][0-9]?\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/ || index(vals["version"], "..") > 0) exit 28
      if (vals["serial"] !~ /^[1-9][0-9]*$/) exit 29
      s = vals["sha256sums_sha256"]
      if (length(s) != 64 || s !~ /^[0-9a-f]+$/) exit 30
      if (vals["decision_ref"] !~ /^D-[1-9][0-9]*$/) exit 31
      if (vals["staging_signoff_ref"] !~ /^#[1-9][0-9]*$/) exit 32
      if (vals["cutover_decision_ref"] !~ /^D-[1-9][0-9]*$/) exit 33
      if (vals["decision_ref"] == vals["cutover_decision_ref"]) exit 34
      print vals["version"] " " vals["serial"] " " s
    }
  ' "$_pp_file"
}

if [ -n "$version_tag" ]; then
  base_url="${HOGMAN_RELEASES_BASE_URL}/download/${version_tag}"
  release_label="$version_tag"
else
  base_url="${HOGMAN_RELEASES_BASE_URL}/latest/download"
  release_label="latest"
fi

umask 077
_tmp="$(mktemp -d "${TMPDIR:-/tmp}/hogman-install.XXXXXX")" || die "failed creating temporary staging directory"
chmod 0700 "$_tmp"

say "Installing Hogman ($release_label) for $os/$arch into $bin_dir"

# 1. Fetch and verify hogman-SHA256SUMS + Ed25519 domain-separated signature.
curl_fetch_bounded "${base_url}/hogman-SHA256SUMS" "$_tmp/hogman-SHA256SUMS" "$MAX_MANIFEST_BYTES" 60 0 \
  || die "failed downloading hogman-SHA256SUMS from ${base_url}"
curl_fetch_bounded "${base_url}/hogman-SHA256SUMS.sig" "$_tmp/hogman-SHA256SUMS.sig" "$MAX_SIG_BYTES" 60 0 \
  || die "failed downloading hogman-SHA256SUMS.sig from ${base_url}"

{
  printf 'hogman-client-release-v2\n'
  cat "$_tmp/hogman-SHA256SUMS"
} > "$_tmp/manifest.ed25519"

_vrc=0
verify_ed25519_payload "$_tmp/manifest.ed25519" "$_tmp/hogman-SHA256SUMS.sig" "$HOGMAN_RELEASE_ED25519_PUBKEYS_PEM" "$_tmp/keys-release" || _vrc=$?
if [ "$_vrc" -eq 2 ]; then
  die "cannot verify release signature on this machine (requires OpenSSL 3+ or macOS osascript); refusing to install"
elif [ "$_vrc" -ne 0 ]; then
  die "Ed25519 release signature verification failed for hogman-SHA256SUMS; refusing to install"
fi

_hdrs="$(parse_manifest_headers "$_tmp/hogman-SHA256SUMS")" \
  || die "verified hogman-SHA256SUMS is missing valid version/serial headers"
manifest_ver="${_hdrs%% *}"
manifest_serial="${_hdrs#* }"

if [ -n "$version_tag" ]; then
  _want_ver="${version_tag#v}"
  if [ "$manifest_ver" != "$_want_ver" ]; then
    die "signed release manifest version ($manifest_ver) does not match requested --version ($version_tag)"
  fi
fi
say "  verified: release signature matches pinned release key (v${manifest_ver}, serial ${manifest_serial})"

# 2. On default `latest` installs, ALSO require and verify `hogman-PROMOTION`
#    against the dedicated pinned promotion Ed25519 key (R2-C1).
if [ -z "$version_tag" ]; then
  curl_fetch_bounded "${base_url}/hogman-PROMOTION" "$_tmp/hogman-PROMOTION" "$MAX_PROMOTION_BYTES" 60 0 \
    || die "failed downloading hogman-PROMOTION (refusing unpromoted latest release)"
  curl_fetch_bounded "${base_url}/hogman-PROMOTION.sig" "$_tmp/hogman-PROMOTION.sig" "$MAX_SIG_BYTES" 60 0 \
    || die "failed downloading hogman-PROMOTION.sig (refusing unpromoted latest release)"

  {
    printf 'hogman-client-promote-v2\n'
    cat "$_tmp/hogman-PROMOTION"
  } > "$_tmp/promotion.ed25519"

  _prc=0
  verify_ed25519_payload "$_tmp/promotion.ed25519" "$_tmp/hogman-PROMOTION.sig" "$HOGMAN_PROMOTION_ED25519_PUBKEYS_PEM" "$_tmp/keys-promote" || _prc=$?
  if [ "$_prc" -eq 2 ]; then
    die "cannot verify promotion signature on this machine (requires OpenSSL 3+ or macOS osascript); refusing to install"
  elif [ "$_prc" -ne 0 ]; then
    die "Ed25519 promotion signature verification failed for hogman-PROMOTION; refusing to install"
  fi

  _promo_parsed="$(parse_promotion_statement "$_tmp/hogman-PROMOTION")" \
    || die "malformed hogman-PROMOTION attestation; refusing to install"
  _promo_ver="${_promo_parsed%% *}"
  _promo_rest="${_promo_parsed#* }"
  _promo_serial="${_promo_rest%% *}"
  _promo_sums_sha="${_promo_rest#* }"

  _actual_sums_sha="$(sha256_file "$_tmp/hogman-SHA256SUMS")" \
    || die "could not compute SHA-256 of hogman-SHA256SUMS"
  if [ "$_promo_sums_sha" != "$_actual_sums_sha" ]; then
    die "hogman-PROMOTION sha256sums_sha256 mismatch (promotion=${_promo_sums_sha}, manifest=${_actual_sums_sha})"
  fi
  if [ "$_promo_ver" != "v${manifest_ver}" ]; then
    die "hogman-PROMOTION version (${_promo_ver}) does not match manifest version (v${manifest_ver})"
  fi
  if [ "$_promo_serial" != "$manifest_serial" ]; then
    die "hogman-PROMOTION serial (${_promo_serial}) does not match manifest serial (${manifest_serial})"
  fi
  say "  verified: promotion signature matches dedicated promotion key"
fi

# 3. Resolve expected SHA-256 checksum strictly from verified hogman-SHA256SUMS.
cli_asset="hogman-${os}-${arch}"
_rc=0
cli_sha="$(extract_expected_sha256 "$_tmp/hogman-SHA256SUMS" "$cli_asset")" || _rc=$?
if [ "$_rc" -eq 9 ]; then
  die "hogman-SHA256SUMS lists $cli_asset more than once; refusing install"
elif [ "$_rc" -ne 0 ] || [ -z "$cli_sha" ]; then
  die "release v${manifest_ver} does not include $cli_asset"
fi

# 4. Download and SHA-256-verify the single hogman binary before modifying any service or file.
download_and_verify_binary() {
  _dv_asset="$1"
  _dv_want="$2"
  _dv_out="$_tmp/$_dv_asset"
  say "  downloading $_dv_asset ..."
  curl_fetch_bounded "${base_url}/${_dv_asset}" "$_dv_out" "$MAX_BINARY_BYTES" 300 1 \
    || die "failed downloading $_dv_asset from ${base_url}"
  _dv_got="$(sha256_file "$_dv_out")" || die "failed computing SHA-256 for $_dv_asset"
  if [ "$_dv_got" != "$_dv_want" ]; then
    die "SHA-256 mismatch for $_dv_asset (expected $_dv_want, got $_dv_got); refusing to install"
  fi
  chmod 0755 "$_dv_out"
  say "  verified: $_dv_asset SHA-256 matches"
}

download_and_verify_binary "$cli_asset" "$cli_sha"

# 5. Prepare target directory and execute exact single-binary cutover order (S6, #5413):
#    Step 1: Stop & unload legacy per-user hogman-hostd service FIRST (fail closed if still running;
#            never touch system-wide /etc/systemd/system units).
#    Step 2: Remove stale regular-file same-UID sibling hogman-hostd binary (never follow symlinks).
#    Step 3: Atomically install the new hogman binary and start/restart unified hogman daemon
#            if legacy hostd or daemon was running (unless HOGMAN_NO_SERVICE is set).
check_target_paths
if [ ! -e "$bin_dir" ]; then
  (umask 022 && mkdir -p "$bin_dir" && chmod 0755 "$bin_dir") \
    || die "could not create install directory: $bin_dir"
fi
check_target_paths
[ -d "$bin_dir" ] || die "install path is not a directory: $bin_dir"

env_is_truthy() {
  _ev="$(printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz' | tr -d ' \t\r\n')"
  case "$_ev" in
    ""|0|false|no) return 1 ;;
    *) return 0 ;;
  esac
}

file_owner_uid() {
  if [ "$os" = "darwin" ]; then
    stat -f '%u' "$1" 2>/dev/null
  else
    stat -c '%u' "$1" 2>/dev/null
  fi
}

launchctl_output_is_running() {
  printf '%s\n' "$1" | LC_ALL=C awk '
    {
      sub(/\r$/, "")
      gsub(/^[ \t]+|[ \t]+$/, "")
      low = tolower($0)
      if (low ~ /^state[ \t]*=[ \t]*running$/) { found = 1 }
      if (low ~ /^pid[ \t]*=[ \t]*[1-9][0-9]*$/) { found = 1 }
    }
    END { exit (found == 1 ? 0 : 1) }
  '
}

legacy_hostd_was_running=0
legacy_hostd_unit_existed=0
daemon_was_installed=0
daemon_was_running=0

retire_legacy_user_hostd() {
  _cur_uid="$(id -u)"
  if [ "$os" = "darwin" ]; then
    _launchctl_cmd=""
    if command -v launchctl >/dev/null 2>&1; then
      _launchctl_cmd="launchctl"
    elif [ -x /bin/launchctl ]; then
      _launchctl_cmd="/bin/launchctl"
    fi

    _la_dir=""
    _hostd_plist=""
    _daemon_plist=""
    if [ -n "${HOME:-}" ] && [ ! -L "$HOME" ]; then
      _la_dir="$HOME/Library/LaunchAgents"
      _hostd_plist="$_la_dir/network.hogman.hostd.plist"
      _daemon_plist="$_la_dir/network.hogman.daemon.plist"
    fi

    if [ -n "$_daemon_plist" ] && [ ! -L "$_la_dir" ] && [ -f "$_daemon_plist" ] && [ ! -L "$_daemon_plist" ]; then
      daemon_was_installed=1
    fi
    if [ -n "$_launchctl_cmd" ]; then
      if _d_out="$("$_launchctl_cmd" print "gui/${_cur_uid}/network.hogman.daemon" 2>/dev/null)"; then
        if launchctl_output_is_running "$_d_out"; then
          daemon_was_running=1
        fi
      fi
    fi

    _hostd_loaded=0
    _hostd_plist_present=0
    if [ -n "$_hostd_plist" ] && [ ! -L "$_la_dir" ]; then
      if [ -e "$_hostd_plist" ] || [ -L "$_hostd_plist" ]; then
        _hostd_plist_present=1
        legacy_hostd_unit_existed=1
      fi
    fi
    if [ -n "$_launchctl_cmd" ]; then
      if _h_out="$("$_launchctl_cmd" print "gui/${_cur_uid}/network.hogman.hostd" 2>/dev/null)"; then
        _hostd_loaded=1
        if launchctl_output_is_running "$_h_out"; then
          legacy_hostd_was_running=1
        fi
      fi
    fi

    if [ "$_hostd_loaded" = "1" ] || [ "$_hostd_plist_present" = "1" ]; then
      if [ -n "$_la_dir" ] && [ -L "$_la_dir" ]; then
        die "refusing to modify symlink LaunchAgents directory: $_la_dir"
      fi
      if [ -n "$_hostd_plist" ] && [ -L "$_hostd_plist" ]; then
        die "refusing to remove symlink legacy plist: $_hostd_plist"
      fi
      if [ -n "$_hostd_plist" ] && [ -d "$_hostd_plist" ]; then
        die "legacy plist path is a directory: $_hostd_plist"
      fi

      if [ -n "$_launchctl_cmd" ]; then
        if ! "$_launchctl_cmd" bootout "gui/${_cur_uid}/network.hogman.hostd" >/dev/null 2>&1; then
          if [ -n "$_hostd_plist" ] && [ -f "$_hostd_plist" ] && [ ! -L "$_hostd_plist" ]; then
            "$_launchctl_cmd" bootout "gui/${_cur_uid}" "$_hostd_plist" >/dev/null 2>&1 || true
          fi
        fi
        # Wait up to 5s (25 x 200ms) for launchd's async SIGTERM drain before failing closed.
        _still_running=0
        _bw_i=0
        while [ "$_bw_i" -le "$BOOTOUT_WAIT_ATTEMPTS" ]; do
          _still_running=0
          if _post_out="$("$_launchctl_cmd" print "gui/${_cur_uid}/network.hogman.hostd" 2>/dev/null)"; then
            if launchctl_output_is_running "$_post_out"; then
              _still_running=1
            fi
          fi
          if [ "$_still_running" = "0" ]; then
            break
          fi
          if [ "$_bw_i" -lt "$BOOTOUT_WAIT_ATTEMPTS" ]; then
            sleep "$BOOTOUT_WAIT_INTERVAL" 2>/dev/null || sleep 1
          fi
          _bw_i=$((_bw_i + 1))
        done
        if [ "$_still_running" = "1" ]; then
          die "legacy per-user LaunchAgent network.hogman.hostd is still running after launchctl bootout; stop it manually before re-running the installer"
        fi
      elif [ "$legacy_hostd_was_running" = "1" ]; then
        die "launchctl is unavailable; cannot confirm legacy network.hogman.hostd stopped"
      fi

      if [ -n "$_hostd_plist" ] && [ -f "$_hostd_plist" ] && [ ! -L "$_hostd_plist" ]; then
        _plist_uid="$(file_owner_uid "$_hostd_plist")" || die "cannot verify owner of legacy plist: $_hostd_plist"
        [ -n "$_plist_uid" ] || die "cannot verify owner of legacy plist: $_hostd_plist"
        if [ "$_plist_uid" != "$_cur_uid" ]; then
          die "refusing to remove legacy plist owned by UID $_plist_uid (expected $_cur_uid): $_hostd_plist"
        fi
        rm -f "$_hostd_plist" || die "failed removing legacy plist: $_hostd_plist"
        say "  retired: removed legacy per-user LaunchAgent $_hostd_plist"
      elif [ "$_hostd_loaded" = "1" ]; then
        say "  retired: unloaded legacy per-user LaunchAgent network.hogman.hostd"
      fi
    fi
  else
    # Linux: strictly per-user systemd units under XDG_CONFIG_HOME/systemd/user or
    # $HOME/.config/systemd/user; NEVER touch system-wide /etc/systemd/system units.
    _systemctl_cmd=""
    if command -v systemctl >/dev/null 2>&1; then
      _systemctl_cmd="systemctl"
    elif [ -x /usr/bin/systemctl ]; then
      _systemctl_cmd="/usr/bin/systemctl"
    elif [ -x /bin/systemctl ]; then
      _systemctl_cmd="/bin/systemctl"
    fi

    _sd_dir=""
    if [ -n "${XDG_CONFIG_HOME:-}" ] && [ ! -L "$XDG_CONFIG_HOME" ]; then
      _sd_dir="$XDG_CONFIG_HOME/systemd/user"
    elif [ -n "${HOME:-}" ] && [ ! -L "$HOME" ]; then
      _sd_dir="$HOME/.config/systemd/user"
    fi
    _wants_dir=""
    _hostd_unit=""
    _hostd_wants=""
    _daemon_unit=""
    if [ -n "$_sd_dir" ]; then
      _wants_dir="$_sd_dir/default.target.wants"
      _hostd_unit="$_sd_dir/hogman-hostd.service"
      _hostd_wants="$_wants_dir/hogman-hostd.service"
      _daemon_unit="$_sd_dir/hogman-daemon.service"
    fi

    _sd_bus=0
    if [ -n "$_systemctl_cmd" ] && "$_systemctl_cmd" --user show-environment >/dev/null 2>&1; then
      _sd_bus=1
    fi

    if [ -n "$_daemon_unit" ] && [ ! -L "$_sd_dir" ] && [ -f "$_daemon_unit" ] && [ ! -L "$_daemon_unit" ]; then
      daemon_was_installed=1
    fi
    if [ "$_sd_bus" = "1" ]; then
      _d_state="$("$_systemctl_cmd" --user show --property=ActiveState --value hogman-daemon.service 2>/dev/null | sed -n '1p' | tr -d '\r\n' || true)"
      if [ "$_d_state" = "active" ]; then
        daemon_was_running=1
      fi
    fi

    _hostd_active=0
    _hostd_files_present=0
    if [ -n "$_sd_dir" ] && [ ! -L "$_sd_dir" ]; then
      if [ -e "$_hostd_unit" ] || [ -L "$_hostd_unit" ]; then
        _hostd_files_present=1
        legacy_hostd_unit_existed=1
      fi
      if [ ! -L "$_wants_dir" ] && { [ -e "$_hostd_wants" ] || [ -L "$_hostd_wants" ]; }; then
        _hostd_files_present=1
        legacy_hostd_unit_existed=1
      fi
    fi
    if [ "$_sd_bus" = "1" ]; then
      _h_state="$("$_systemctl_cmd" --user show --property=ActiveState --value hogman-hostd.service 2>/dev/null | sed -n '1p' | tr -d '\r\n' || true)"
      case "$_h_state" in
        active|activating|deactivating|reloading)
          _hostd_active=1
          legacy_hostd_was_running=1
          ;;
      esac
    fi

    if [ "$_hostd_active" = "1" ] || [ "$_hostd_files_present" = "1" ]; then
      if [ -n "$_sd_dir" ] && [ -L "$_sd_dir" ]; then
        die "refusing to modify symlink systemd user directory: $_sd_dir"
      fi
      if [ -n "$_hostd_unit" ] && [ -L "$_hostd_unit" ]; then
        die "refusing to remove symlink legacy unit: $_hostd_unit"
      fi
      if [ -n "$_hostd_unit" ] && [ -d "$_hostd_unit" ]; then
        die "legacy unit path is a directory: $_hostd_unit"
      fi
      if [ -n "$_hostd_wants" ] && [ ! -L "$_wants_dir" ] && [ -e "$_hostd_wants" ] && [ ! -L "$_hostd_wants" ]; then
        die "refusing to remove non-symlink systemd wants entry: $_hostd_wants"
      fi

      if [ "$_sd_bus" = "1" ]; then
        "$_systemctl_cmd" --user disable --now hogman-hostd.service >/dev/null 2>&1 || true
        # Fail closed if legacy per-user hogman-hostd.service is still active or cannot be inspected.
        _post_raw="$("$_systemctl_cmd" --user show --property=ActiveState --value hogman-hostd.service 2>/dev/null)" \
          || die "failed verifying legacy hogman-hostd.service stopped via systemctl --user show"
        _post_state="$(printf '%s\n' "$_post_raw" | sed -n '1p' | tr -d '\r\n')"
        case "$_post_state" in
          active|activating|deactivating|reloading)
            die "legacy per-user systemd service hogman-hostd.service is still $_post_state after disable --now; stop it manually before re-running the installer"
            ;;
        esac
      else
        # Fail closed when systemd --user bus is unavailable: verify no same-UID hogman-hostd
        # process is running before removing the legacy unit file (or die if process inspection
        # is unavailable).
        if command -v pgrep >/dev/null 2>&1; then
          _pg_rc=0
          pgrep -u "$_cur_uid" -x hogman-hostd >/dev/null 2>&1 || _pg_rc=$?
          if [ "$_pg_rc" = "0" ]; then
            die "legacy hogman-hostd process is still running (systemd --user bus unavailable); stop hogman-hostd manually before re-running the installer"
          elif [ "$_pg_rc" != "1" ]; then
            die "failed verifying legacy hogman-hostd stopped via pgrep (exit $_pg_rc, systemd --user bus unavailable); stop hogman-hostd manually before re-running the installer"
          fi
        elif command -v ps >/dev/null 2>&1; then
          _ps_out="$(ps -u "$_cur_uid" -o comm= 2>/dev/null)" \
            || die "failed verifying legacy hogman-hostd stopped via ps (systemd --user bus unavailable); stop hogman-hostd manually before re-running the installer"
          if printf '%s\n' "$_ps_out" | LC_ALL=C awk '{ gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 == "hogman-hostd") found=1 } END { exit (found==1 ? 0 : 1) }'; then
            die "legacy hogman-hostd process is still running (systemd --user bus unavailable); stop hogman-hostd manually before re-running the installer"
          fi
        else
          die "systemd --user bus is unavailable and neither pgrep nor ps is available to verify legacy hogman-hostd stopped; stop hogman-hostd manually and remove $_hostd_unit before re-running the installer"
        fi
      fi

      if [ -n "$_hostd_wants" ] && [ ! -L "$_wants_dir" ] && [ -L "$_hostd_wants" ]; then
        _wants_uid="$(file_owner_uid "$_hostd_wants")" || die "cannot verify owner of legacy wants symlink: $_hostd_wants"
        [ -n "$_wants_uid" ] || die "cannot verify owner of legacy wants symlink: $_hostd_wants"
        if [ "$_wants_uid" != "$_cur_uid" ]; then
          die "refusing to remove legacy wants symlink owned by UID $_wants_uid (expected $_cur_uid): $_hostd_wants"
        fi
        rm -f "$_hostd_wants" || die "failed removing legacy wants symlink: $_hostd_wants"
      fi
      if [ -n "$_hostd_unit" ] && [ -f "$_hostd_unit" ] && [ ! -L "$_hostd_unit" ]; then
        _unit_uid="$(file_owner_uid "$_hostd_unit")" || die "cannot verify owner of legacy unit: $_hostd_unit"
        [ -n "$_unit_uid" ] || die "cannot verify owner of legacy unit: $_hostd_unit"
        if [ "$_unit_uid" != "$_cur_uid" ]; then
          die "refusing to remove legacy unit owned by UID $_unit_uid (expected $_cur_uid): $_hostd_unit"
        fi
        rm -f "$_hostd_unit" || die "failed removing legacy unit: $_hostd_unit"
      fi
      if [ "$_sd_bus" = "1" ]; then
        "$_systemctl_cmd" --user daemon-reload >/dev/null 2>&1 || true
      fi
      say "  retired: removed legacy per-user systemd service hogman-hostd.service"
    fi
  fi
}

remove_stale_sibling_hostd() {
  _hostd_dst="$bin_dir/hogman-hostd"
  [ ! -L "$bin_dir" ] || die "refusing to modify symlink directory: $bin_dir"
  if [ -L "$_hostd_dst" ]; then
    die "refusing to remove symlink legacy binary: $_hostd_dst"
  fi
  if [ -d "$_hostd_dst" ]; then
    die "legacy binary path is a directory: $_hostd_dst"
  fi
  if [ -e "$_hostd_dst" ]; then
    [ -f "$_hostd_dst" ] || die "refusing to remove non-regular legacy binary: $_hostd_dst"
    _cur_uid="$(id -u)"
    _hostd_uid="$(file_owner_uid "$_hostd_dst")" || die "cannot verify owner of legacy binary: $_hostd_dst"
    [ -n "$_hostd_uid" ] || die "cannot verify owner of legacy binary: $_hostd_dst"
    if [ "$_hostd_uid" != "$_cur_uid" ]; then
      die "refusing to remove legacy binary owned by UID $_hostd_uid (expected $_cur_uid): $_hostd_dst"
    fi
    rm -f "$_hostd_dst" || die "failed removing stale legacy binary: $_hostd_dst"
    say "  retired: removed stale legacy binary $_hostd_dst"
  fi
}

atomic_install_binary() {
  _cli_src="$1"
  _cli_dst="$bin_dir/hogman"

  [ ! -L "$bin_dir" ] || die "refusing to install into symlink directory: $bin_dir"
  [ ! -L "$_cli_dst" ] || die "refusing to overwrite symlink binary: $_cli_dst"
  [ ! -d "$_cli_dst" ] || die "target path is a directory: $_cli_dst"

  _stage_cli="$(mktemp "$bin_dir/.hogman.tmp.XXXXXX")" || die "could not stage temporary hogman file in $bin_dir"
  cp "$_cli_src" "$_stage_cli" || die "failed copying hogman into $bin_dir"
  chmod 0755 "$_stage_cli" || die "failed setting executable permissions on hogman"

  [ ! -L "$_cli_dst" ] || die "refusing to overwrite symlink binary: $_cli_dst"
  mv -f "$_stage_cli" "$_cli_dst" || die "failed moving hogman into $_cli_dst"
  _stage_cli=""
}

# Step 1: Retire legacy per-user hogman-hostd service FIRST (fail closed if still running).
retire_legacy_user_hostd

# Step 2: Remove any stale sibling hogman-hostd regular file strictly AFTER Step 1 succeeded.
remove_stale_sibling_hostd

# Step 3: Atomically install the new single hogman binary.
atomic_install_binary "$_tmp/$cli_asset"

# 6. Verify installed binary execution and start/restart unified daemon if previously active.
cli_ver_out="$("$bin_dir/hogman" --version)" || die "installed $bin_dir/hogman failed --version check"
say "Installed: $bin_dir/hogman ($cli_ver_out)"

if [ "$legacy_hostd_was_running" = "1" ] || [ "$legacy_hostd_unit_existed" = "1" ] || [ "$daemon_was_running" = "1" ] || [ "$daemon_was_installed" = "1" ]; then
  if env_is_truthy "${HOGMAN_NO_SERVICE:-}"; then
    say "Skipped starting unified hogman daemon service (HOGMAN_NO_SERVICE is set)."
  else
    if [ "$daemon_was_installed" = "1" ] && [ "$daemon_was_running" = "1" ]; then
      _svc_action="restart"
    elif [ "$daemon_was_installed" = "1" ]; then
      _svc_action="start"
    else
      _svc_action="install"
    fi
    say "Starting unified hogman daemon service (hogman service ${_svc_action})..."
    if "$bin_dir/hogman" service "$_svc_action"; then
      say "Unified hogman daemon service is active."
    else
      printf 'Warning: hogman service %s failed; run "%s/hogman service %s" manually.\n' \
        "$_svc_action" "$bin_dir" "$_svc_action" >&2
    fi
  fi
fi

# 7. Ensure install directory is on PATH (unless --no-path).
append_path_to_rc_file() {
  _rc_file="$1"
  _rc_path_line="$2"
  if [ -L "$_rc_file" ] || [ -d "$_rc_file" ] || { [ -e "$_rc_file" ] && [ ! -f "$_rc_file" ]; }; then
    say "Skipped updating $_rc_file (symlink or non-regular file)."
    return 1
  elif [ -f "$_rc_file" ] && grep -Fqx -- "$_rc_path_line" "$_rc_file" 2>/dev/null; then
    return 0
  else
    if {
      printf '\n# Added by Hogman installer\n'
      printf '%s\n' "$_rc_path_line"
    } >> "$_rc_file"; then
      say "Added $bin_dir to $_rc_file"
      return 0
    else
      say "Skipped updating $_rc_file (could not write)."
      return 1
    fi
  fi
}

case ":${PATH:-}:" in
  *":${bin_dir}:"*) in_path=1 ;;
  *) in_path=0 ;;
esac

if [ "$no_path" = "0" ] && [ "$in_path" = "0" ]; then
  path_line=""
  if [ -n "${HOME:-}" ] && [ "$bin_dir" = "$HOME/.local/bin" ]; then
    path_line='export PATH="$HOME/.local/bin:$PATH"'
  else
    case "$bin_dir" in
      ""|*[!A-Za-z0-9._/@+-]*)
        path_line=""
        ;;
      *)
        path_line="export PATH=\"${bin_dir}:\$PATH\""
        ;;
    esac
  fi

  if [ -n "$path_line" ] && [ -n "${HOME:-}" ] && [ ! -L "$HOME" ]; then
    case "${SHELL:-}" in
      */zsh)
        append_path_to_rc_file "$HOME/.zshrc" "$path_line" || true
        say "Run: $path_line  (or open a new terminal)"
        ;;
      */bash)
        if [ "$os" = "darwin" ]; then
          # macOS Terminal.app launches bash as a login shell, which reads only the
          # first existing file among ~/.bash_profile, ~/.bash_login, and ~/.profile
          # (and does not source ~/.bashrc by default).
          if [ -L "$HOME/.bash_profile" ] || [ -e "$HOME/.bash_profile" ]; then
            _login_rc="$HOME/.bash_profile"
            _login_rc_display='~/.bash_profile'
          elif [ -L "$HOME/.bash_login" ] || [ -e "$HOME/.bash_login" ]; then
            _login_rc="$HOME/.bash_login"
            _login_rc_display='~/.bash_login'
          elif [ -L "$HOME/.profile" ] || [ -e "$HOME/.profile" ]; then
            _login_rc="$HOME/.profile"
            _login_rc_display='~/.profile'
          else
            _login_rc="$HOME/.bash_profile"
            _login_rc_display='~/.bash_profile'
          fi
          if append_path_to_rc_file "$_login_rc" "$path_line"; then
            _login_rc_ready=1
          else
            _login_rc_ready=0
          fi
          if [ -L "$HOME/.bashrc" ] || [ -e "$HOME/.bashrc" ]; then
            append_path_to_rc_file "$HOME/.bashrc" "$path_line" || true
          fi
          if [ "$_login_rc_ready" = "1" ]; then
            say "Run: source ${_login_rc_display}  (or open a new terminal)"
          else
            say "Run: $path_line  (or open a new terminal)"
          fi
        else
          append_path_to_rc_file "$HOME/.bashrc" "$path_line" || true
          say "Run: $path_line  (or open a new terminal)"
        fi
        ;;
      *)
        append_path_to_rc_file "$HOME/.profile" "$path_line" || true
        say "Run: $path_line  (or open a new terminal)"
        ;;
    esac
  else
    say "Add $bin_dir to your PATH to run hogman directly."
  fi
fi

# 8. Next steps.
say ""
say "Next steps:"
say "  Create a new pen:             hogman init"
say "  Join an existing pen:         hogman knock"
say "  Join as an always-on server:  hogman knock --server"
say "  (Joining prompts for a door key from 'hogman open'; owner confirms with 'hogman approve'.)"
