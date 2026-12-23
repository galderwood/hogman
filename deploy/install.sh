#!/bin/sh
# Install Hogman (hogman and hogman-hostd) on macOS or Linux without sudo.
#
#   curl -fsSL https://hogman.network/install.sh | sh
#
# Flags:
#   --version <tag>    Install a specific V2 release or prerelease tag (e.g. v0.2.1)
#   --bin-dir <dir>    Install directory (default: $HOME/.local/bin)
#   --no-path          Do not update shell startup files (~/.zshrc, ~/.bashrc, ~/.profile)
#   -h, --help         Show this help text
#
# Security boundary:
#   Downloads strictly over HTTPS from GitHub Releases and verifies:
#     1. Domain-separated Ed25519 release signature (`hogman-client-release-v2\n || hogman-SHA256SUMS`)
#        against the pinned release public key (OpenSSL 3+ or stock macOS JXA RFC 8032 verifier).
#     2. On default `latest` installs, domain-separated Ed25519 promotion signature
#        (`hogman-client-promote-v2\n || hogman-PROMOTION`) against the dedicated pinned promotion
#        public key, binding `sha256sums_sha256`, `version`, and `serial` to `hogman-SHA256SUMS`.
#     3. Binary SHA-256 against the verified manifest before staging and atomic replacement.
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

say() { printf '%s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install.sh [--version <tag>] [--bin-dir <dir>] [--no-path] [-h|--help]

Install Hogman (hogman and hogman-hostd) into $HOME/.local/bin without sudo.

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
  say "note: --server is no longer needed; hogman-hostd is now always installed."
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
_stage_hostd=""
_cleanup() {
  if [ -n "${_stage_cli:-}" ]; then
    rm -f "$_stage_cli" 2>/dev/null || true
    _stage_cli=""
  fi
  if [ -n "${_stage_hostd:-}" ]; then
    rm -f "$_stage_hostd" 2>/dev/null || true
    _stage_hostd=""
  fi
  if [ -n "${_tmp:-}" ]; then
    rm -rf "$_tmp" 2>/dev/null || true
    _tmp=""
  fi
}

trap '_cleanup' EXIT
trap 'trap - EXIT; _cleanup; exit 130' INT
trap 'trap - EXIT; _cleanup; exit 143' TERM

# Refuse symlink target directory or symlink target binaries up front.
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
    die "refusing to overwrite symlink binary: $bin_dir/hogman-hostd"
  fi
  if [ -d "$bin_dir/hogman-hostd" ]; then
    die "target path is a directory: $bin_dir/hogman-hostd"
  fi
  if [ -L "$bin_dir/hogman.old" ]; then
    die "refusing to overwrite symlink backup path: $bin_dir/hogman.old"
  fi
  if [ -d "$bin_dir/hogman.old" ]; then
    die "backup path is a directory: $bin_dir/hogman.old"
  fi
}

check_target_paths

curl_fetch_bounded() {
  _cf_url="$1"
  _cf_dest="$2"
  _cf_max="$3"
  _cf_timeout="$4"
  _cf_progress="${5:-0}"
  rm -f "$_cf_dest"
  if [ "$_cf_progress" = "1" ] && [ -t 2 ] && [ "${TERM:-}" != "dumb" ]; then
    curl -fL --progress-bar \
      --tlsv1.2 --proto '=https' --proto-redir '=https' \
      --max-redirs 5 --connect-timeout 15 --max-time "$_cf_timeout" \
      --max-filesize "$_cf_max" \
      "$_cf_url" -o "$_cf_dest" || return 1
  else
    curl -fsSL \
      --tlsv1.2 --proto '=https' --proto-redir '=https' \
      --max-redirs 5 --connect-timeout 15 --max-time "$_cf_timeout" \
      --max-filesize "$_cf_max" \
      "$_cf_url" -o "$_cf_dest" || return 1
  fi
  [ -f "$_cf_dest" ] || return 1
  _cf_sz="$(file_size_bytes "$_cf_dest")"
  [ -n "$_cf_sz" ] && [ "$_cf_sz" -gt 0 ] && [ "$_cf_sz" -le "$_cf_max" ] || return 2
  return 0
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

# 3. Resolve expected SHA-256 checksums strictly from verified hogman-SHA256SUMS.
cli_asset="hogman-${os}-${arch}"
_rc=0
cli_sha="$(extract_expected_sha256 "$_tmp/hogman-SHA256SUMS" "$cli_asset")" || _rc=$?
if [ "$_rc" -eq 9 ]; then
  die "hogman-SHA256SUMS lists $cli_asset more than once; refusing install"
elif [ "$_rc" -ne 0 ] || [ -z "$cli_sha" ]; then
  die "release v${manifest_ver} does not include $cli_asset"
fi

hostd_asset="hogman-hostd-${os}-${arch}"
_rc=0
hostd_sha="$(extract_expected_sha256 "$_tmp/hogman-SHA256SUMS" "$hostd_asset")" || _rc=$?
if [ "$_rc" -eq 9 ]; then
  die "hogman-SHA256SUMS lists $hostd_asset more than once; refusing install"
elif [ "$_rc" -ne 0 ] || [ -z "$hostd_sha" ]; then
  die "release v${manifest_ver} does not include $hostd_asset"
fi

# 4. Download and SHA-256-verify both binaries before installing either.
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
download_and_verify_binary "$hostd_asset" "$hostd_sha"

# 5. Prepare target directory and atomically install staged binary(ies).
check_target_paths
if [ ! -e "$bin_dir" ]; then
  (umask 022 && mkdir -p "$bin_dir" && chmod 0755 "$bin_dir") \
    || die "could not create install directory: $bin_dir"
fi
check_target_paths
[ -d "$bin_dir" ] || die "install path is not a directory: $bin_dir"

atomic_install_binary_pair() {
  _cli_src="$1"
  _hostd_src="$2"
  _cli_dst="$bin_dir/hogman"
  _hostd_dst="$bin_dir/hogman-hostd"
  _cli_old="$bin_dir/hogman.old"
  _cli_had_old=0

  [ ! -L "$bin_dir" ] || die "refusing to install into symlink directory: $bin_dir"
  [ ! -L "$_cli_dst" ] || die "refusing to overwrite symlink binary: $_cli_dst"
  [ ! -L "$_hostd_dst" ] || die "refusing to overwrite symlink binary: $_hostd_dst"
  [ ! -L "$_cli_old" ] || die "refusing to overwrite symlink backup path: $_cli_old"
  [ ! -d "$_cli_old" ] || die "backup path is a directory: $_cli_old"

  # Stage both binaries in $bin_dir before replacing either target.
  _stage_cli="$(mktemp "$bin_dir/.hogman.tmp.XXXXXX")" || die "could not stage temporary hogman file in $bin_dir"
  cp "$_cli_src" "$_stage_cli" || die "failed copying hogman into $bin_dir"
  chmod 0755 "$_stage_cli" || die "failed setting executable permissions on hogman"

  _stage_hostd="$(mktemp "$bin_dir/.hogman-hostd.tmp.XXXXXX")" || die "could not stage temporary hogman-hostd file in $bin_dir"
  cp "$_hostd_src" "$_stage_hostd" || die "failed copying hogman-hostd into $bin_dir"
  chmod 0755 "$_stage_hostd" || die "failed setting executable permissions on hogman-hostd"

  # Preserve a .old backup of existing hogman across the hogman-hostd swap so we can
  # restore hogman if moving hogman-hostd fails.
  if [ -f "$_cli_dst" ] && [ ! -L "$_cli_dst" ]; then
    rm -f "$_cli_old"
    if ln "$_cli_dst" "$_cli_old" 2>/dev/null || cp -p "$_cli_dst" "$_cli_old"; then
      _cli_had_old=1
    else
      rm -f "$_cli_old" 2>/dev/null || true
      die "failed creating rollback backup $_cli_old before replacing hogman"
    fi
  fi

  [ ! -L "$_cli_dst" ] || { [ "$_cli_had_old" = "1" ] && rm -f "$_cli_old" 2>/dev/null || true; die "refusing to overwrite symlink binary: $_cli_dst"; }
  if ! mv -f "$_stage_cli" "$_cli_dst"; then
    [ "$_cli_had_old" = "1" ] && rm -f "$_cli_old" 2>/dev/null || true
    die "failed moving hogman into $_cli_dst"
  fi
  _stage_cli=""

  if [ -L "$_hostd_dst" ] || ! mv -f "$_stage_hostd" "$_hostd_dst"; then
    if [ "$_cli_had_old" = "1" ]; then
      mv -f "$_cli_old" "$_cli_dst" 2>/dev/null || true
    else
      rm -f "$_cli_dst" 2>/dev/null || true
    fi
    die "failed moving hogman-hostd into $_hostd_dst (restored previous hogman state)"
  fi
  _stage_hostd=""

  if [ "$_cli_had_old" = "1" ]; then
    rm -f "$_cli_old" 2>/dev/null || true
  fi
}

atomic_install_binary_pair "$_tmp/$cli_asset" "$_tmp/$hostd_asset"

# 6. Verify installed binary execution.
cli_ver_out="$("$bin_dir/hogman" --version)" || die "installed $bin_dir/hogman failed --version check"
say "Installed: $bin_dir/hogman ($cli_ver_out)"
hostd_ver_out="$("$bin_dir/hogman-hostd" --version)" || die "installed $bin_dir/hogman-hostd failed --version check"
say "Installed: $bin_dir/hogman-hostd ($hostd_ver_out)"

# 7. Ensure install directory is on PATH (unless --no-path).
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
      */zsh)  rc_file="$HOME/.zshrc" ;;
      */bash) rc_file="$HOME/.bashrc" ;;
      *)      rc_file="$HOME/.profile" ;;
    esac
    if [ -L "$rc_file" ] || [ -d "$rc_file" ]; then
      say "Skipped updating $rc_file (symlink or directory)."
    elif [ -f "$rc_file" ] && grep -Fqx "$path_line" "$rc_file" 2>/dev/null; then
      :
    else
      {
        printf '\n# Added by Hogman installer\n'
        printf '%s\n' "$path_line"
      } >> "$rc_file"
      say "Added $bin_dir to $rc_file"
    fi
    say "Run: $path_line  (or open a new terminal)"
  else
    say "Add $bin_dir to your PATH to run hogman directly."
  fi
fi

# 8. Next steps.
say ""
say "Next steps:"
say "  Create a new pen:             hogman init --pen <name> --handle <you>"
say "  Join an existing pen:         hogman knock"
say "  Join as an always-on server:  hogman knock --server"
say "  (Joining prompts for a door key from 'hogman open'; owner confirms with 'hogman approve'.)"
