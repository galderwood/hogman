#!/bin/sh
# Join a Hogman pen.
#
#   curl -fsS https://<your pen's address>/start | sh
#
# It's safe to read this first: it's short. It asks for your invite link, then
# downloads hogman for this computer from the address in that link,
# checks it against the SHA-256 published there, saves it as ~/hogman
# (keep it: it updates, shares things and leaves later), and runs it.
#
# Your invite link is only sent to the pen host it belongs to — never to any
# third party. Passing it on the command line (below) avoids a second prompt;
# treat the command like a password and don't share it.
#
# Usage: curl -fsS https://<address>/start | sh -s -- '<invite link or code>' [hogman options]
set -eu

valid_host() {
  _vh="$1"
  case "$_vh" in
    ""|[!a-zA-Z0-9]*|*[!a-zA-Z0-9.:-]*|*..*) return 1 ;;
  esac
  [ "${#_vh}" -le 253 ] || return 1
  return 0
}

# Pen gate host baked in by registrar at serve time (empty in static source).
HOGMAN_BAKED_HOST=""
# Pinned Ed25519 release signing public keyring (must match
# core/join/internal/releasesig/keys.go PinnedReleaseEd25519PubKeysPEM).
# Multiple PEM blocks are supported for append-rotate-retire key rotation.
#
# Cryptographic boundary (I-02): POSIX start.sh verifies Ed25519 (SHA256SUMS.sig)
# for initial client bootstrap using tools available on stock Linux/macOS hosts
# (OpenSSL 3+ or macOS osascript/shasum). Once installed, `hogman update`
# enforces strict AND dual Ed25519 + FIPS 204 ML-DSA-87 verification plus signed
# release version/serial anti-rollback.
HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAr8KUkcvnezl/nkTO/zIih1byfLYN62hNhtI0lQzUN3g=
-----END PUBLIC KEY-----'
if [ -n "$HOGMAN_BAKED_HOST" ]; then
  if ! valid_host "$HOGMAN_BAKED_HOST"; then
    printf '\n✗ unexpected baked host: %s\n' "$HOGMAN_BAKED_HOST" >&2; exit 1
  fi
  if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
    _baked_lc="$(printf '%s' "$HOGMAN_BAKED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
    _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
    if [ "$_baked_lc" != "$_exp_lc" ]; then
      printf '\n✗ refusing: script is pinned to %s (expected %s)\n' "$HOGMAN_BAKED_HOST" "$HOGMAN_EXPECTED_HOST" >&2
      exit 1
    fi
  else
    HOGMAN_EXPECTED_HOST="$HOGMAN_BAKED_HOST"
  fi
fi

say() { printf '%s\n' "$*"; }
die() { printf '\n✗ %s\n' "$*" >&2; exit 1; }
# A terminal we can really open (/dev/tty exists even where opening it fails).
have_tty() { (exec </dev/tty) 2>/dev/null; }

# Validate and canonicalize a 12-char Crockford base32 pen code into xxxx-xxxx-xxxx.
# Sets _pen_code_fmt on success; returns 1 on invalid input.
canon_pen_code() {
  _raw="$1"
  _stripped="$(printf '%s' "$_raw" | tr -d '-')"
  case "$_stripped" in
    ""|*[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ]*) return 1 ;;
  esac
  _canon="$(printf '%s' "$_stripped" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz' | tr 'oil' '011')"
  case "$_canon" in
    *[!0123456789abcdefghjkmnpqrstvwxyz]*) return 1 ;;
  esac
  case "$_canon" in
    ????????????) ;;
    *) return 1 ;;
  esac
  _p1="${_canon%????????}"
  _rest="${_canon#????}"
  _p2="${_rest%????}"
  _p3="${_canon#????????}"
  _pen_code_fmt="${_p1}-${_p2}-${_p3}"
  return 0
}

case "$(uname -s)" in
  Darwin) os="Darwin"; config_base="$HOME/Library/Application Support/hogman" ;;
  Linux)  os="Linux";  config_base="${XDG_CONFIG_HOME:-$HOME/.config}/hogman" ;;
  *) die "this computer isn't supported yet ($(uname -s)): use a Mac or Linux computer" ;;
esac
arch="$(uname -m)"
file="hogman-$os-$arch"

if command -v sha256sum >/dev/null 2>&1; then
  sum() {
    _sum_out="$(sha256sum "$1")" || return 1
    printf '%s\n' "${_sum_out%% *}" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
  }
elif command -v shasum >/dev/null 2>&1; then
  sum() {
    _sum_out="$(shasum -a 256 "$1")" || return 1
    printf '%s\n' "${_sum_out%% *}" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
  }
else die "no sha256sum or shasum on this computer to check the download with"; fi

_cleanup_dl() {
  [ -n "${_stage:-}" ] && rm -f "$_stage"
  [ -n "${_tmp:-}" ] && rm -rf "$_tmp"
  _stage=""
  _tmp=""
  trap - EXIT INT TERM
}

_curl_fetch() {
  _allow_redir="$1"
  _progress="$2"
  _url="$3"
  _dest="$4"
  if [ "$_allow_redir" = 1 ]; then
    if [ "$_progress" = 1 ]; then
      curl -fL --progress-bar --max-redirs 5 --connect-timeout 15 --max-time 120 --tlsv1.2 --proto =https --proto-redir =https "$_url" -o "$_dest"
    else
      curl -fsSL --max-redirs 5 --connect-timeout 15 --max-time 120 --tlsv1.2 --proto =https --proto-redir =https "$_url" -o "$_dest"
    fi
  else
    if [ "$_progress" = 1 ]; then
      curl -f --progress-bar --connect-timeout 15 --max-time 120 --tlsv1.2 --proto =https "$_url" -o "$_dest"
    else
      curl -fsS --connect-timeout 15 --max-time 120 --tlsv1.2 --proto =https "$_url" -o "$_dest"
    fi
  fi
}

verify_sums_ed25519() {
  _v_sums="$1"
  _v_sig="$2"
  _v_dir="$3"
  _sig_len="$(wc -c < "$_v_sig" | tr -d ' \t\r\n')"
  [ "$_sig_len" = "64" ] || return 1

  # Split pinned PEM blocks into individual files without non-portable {n} awk regexes.
  _key_count="$(printf '%s\n' "$HOGMAN_RELEASE_ED25519_PUBKEYS_PEM" | awk -v d="$_v_dir" '
    /^-----BEGIN PUBLIC KEY-----$/ { in_blk=1; n++; f=d "/relkey-" n ".pem"; print > f; next }
    in_blk { print >> f }
    /^-----END PUBLIC KEY-----$/ { in_blk=0; close(f) }
    END { print n+0 }
  ')" || return 1
  [ "${_key_count:-0}" -gt 0 ] || return 1

  # Primary path: OpenSSL 3+ native Ed25519 verification (Linux and Homebrew macOS).
  if command -v openssl >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    for _kf in "$_v_dir"/relkey-*.pem; do
      [ -f "$_kf" ] || continue
      if openssl pkeyutl -verify -pubin -inkey "$_kf" -rawin -in "$_v_sums" -sigfile "$_v_sig" >/dev/null 2>&1; then
        return 0
      fi
    done
    return 1
  fi

  # Fallback for stock macOS (LibreSSL lacks pkeyutl -rawin): verify RFC 8032 §5.1.7
  # Ed25519 using native /usr/bin/shasum -a 512 and JavaScriptCore BigInt via osascript.
  if [ "$os" = "Darwin" ] && command -v /usr/bin/osascript >/dev/null 2>&1 && command -v /usr/bin/shasum >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1; then
    _sig_hex="$(od -An -tx1 "$_v_sig" | tr -d ' \t\r\n')"
    [ "${#_sig_hex}" = "128" ] || return 1
    dd if="$_v_sig" of="$_v_dir/sig_r" bs=1 count=32 2>/dev/null || return 1
    for _kf in "$_v_dir"/relkey-*.pem; do
      [ -f "$_kf" ] || continue
      sed -e '/^-----BEGIN /d' -e '/^-----END /d' "$_kf" | openssl base64 -d > "$_v_dir/pub.der" 2>/dev/null || continue
      _der_hex="$(od -An -tx1 "$_v_dir/pub.der" | tr -d ' \t\r\n')"
      case "$_der_hex" in
        302a300506032b6570032100*) ;;
        *) continue ;;
      esac
      [ "${#_der_hex}" = "88" ] || continue
      _pub_hex="${_der_hex#302a300506032b6570032100}"
      dd if="$_v_dir/pub.der" of="$_v_dir/pub_raw" bs=1 skip=12 count=32 2>/dev/null || continue
      _h_out="$(cat "$_v_dir/sig_r" "$_v_dir/pub_raw" "$_v_sums" | /usr/bin/shasum -a 512)" || continue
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

download_and_install() {
  _src_label="$1"
  _sums_url="$2"
  _bin_url="$3"
  _allow_redir="${4:-0}"
  _tmp=""
  _stage=""
  _tmp="$(mktemp -d "${TMPDIR:-/tmp}/hogman.XXXXXX")" || return 4
  trap '_cleanup_dl' EXIT
  trap 'trap - EXIT; _cleanup_dl; exit 130' INT
  trap 'trap - EXIT; _cleanup_dl; exit 143' TERM
  say ""
  say "• Downloading hogman for $os $arch from $_src_label"
  _curl_fetch "$_allow_redir" 0 "$_sums_url" "$_tmp/SHA256SUMS" || {
    _cleanup_dl; return 1
  }
  _curl_fetch "$_allow_redir" 0 "${_sums_url}.sig" "$_tmp/SHA256SUMS.sig" || {
    _cleanup_dl; return 5
  }
  _vrc=0
  verify_sums_ed25519 "$_tmp/SHA256SUMS" "$_tmp/SHA256SUMS.sig" "$_tmp" || _vrc=$?
  if [ "$_vrc" -eq 2 ]; then
    _cleanup_dl
    die "cannot verify release signature on this computer (requires OpenSSL 3+ or macOS osascript); refusing to install"
  elif [ "$_vrc" -ne 0 ]; then
    _cleanup_dl
    die "release signature verification failed for SHA256SUMS; refusing to install"
  fi
  say "  checked: release signature matches pinned key"
  # Avoid {n} regex intervals (unsupported by Debian 12 / Ubuntu 22.04 mawk 1.3.4).
  _want="$(awk -v f="$file" '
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
    }
  ' "$_tmp/SHA256SUMS")" || {
    _awk_rc=$?
    _cleanup_dl
    if [ "$_awk_rc" -eq 9 ]; then
      die "SHA256SUMS lists $file more than once; refusing download"
    fi
    return 2
  }
  [ -n "$_want" ] || { _cleanup_dl; return 2; }
  if [ -t 2 ] && [ "${TERM:-}" != "dumb" ] && [ "${HOGMAN_NO_SPINNER:-}" != "1" ]; then
    _curl_fetch "$_allow_redir" 1 "$_bin_url" "$_tmp/hogman" || {
      _cleanup_dl; return 3
    }
  else
    _curl_fetch "$_allow_redir" 0 "$_bin_url" "$_tmp/hogman" || {
      _cleanup_dl; return 3
    }
  fi
  _got="$(sum "$_tmp/hogman")" || {
    _cleanup_dl
    die "could not compute SHA-256 of the downloaded binary; not running it"
  }
  if [ "$_got" != "$_want" ]; then
    _cleanup_dl
    die "the download doesn't match its published SHA-256 (want $_want, got $_got); not running it"
  fi
  say "  checked: SHA-256 matches"
  # Stage inside $HOME via mktemp (O_CREAT|O_EXCL) before rename so replacing a
  # running ~/hogman is an atomic same-filesystem rename (avoiding ETXTBSY across
  # tmpfs -> $HOME and avoiding predictable temp filenames).
  _stage="$(mktemp "$HOME/.hogman.tmp.XXXXXX")" || { _cleanup_dl; return 4; }
  if ! { cp "$_tmp/hogman" "$_stage" && chmod 0755 "$_stage" && mv -f "$_stage" "$HOME/hogman"; }; then
    _cleanup_dl
    return 4
  fi
  _stage=""
  say "  saved as $HOME/hogman (keep it: it updates, shares and leaves later)"
  _cleanup_dl
  return 0
}

# Check if this computer already belongs to any Hogman pens.
has_pens=0
host_in_pens=0
first_pen_host=""
for cfg in "$config_base"/*/config.json; do
  [ -f "$cfg" ] || continue
  has_pens=1
  ls_host="$(sed -n 's/.*"login_server"[[:space:]]*:[[:space:]]*"https:\/\/\([^/"[:space:]]*\)".*/\1/p' "$cfg" | head -n 1)"
  valid_host "$ls_host" || ls_host=""
  if [ -n "$ls_host" ]; then
    [ -z "$first_pen_host" ] && first_pen_host="$ls_host"
    if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
      _ls_lc="$(printf '%s' "$ls_host" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
      _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
      if [ "$_ls_lc" = "$_exp_lc" ]; then
        host_in_pens=1
      fi
    fi
  fi
done

install_only=0
link_stdin=0
if [ "${1:-}" = "--install-only" ]; then
  install_only=1
  shift
  [ $# -eq 0 ] || die "--install-only does not accept extra arguments"
  link=""
elif [ "${1:-}" = "--link-stdin" ]; then
  link_stdin=1
  shift
  link=""
else
  link="${1:-}"
  [ $# -gt 0 ] && shift   # anything after the link goes to hogman (e.g. --handle NAME)
fi

if [ "$install_only" = 1 ]; then
  installed=0
  rc=0
  if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
    valid_host "$HOGMAN_EXPECTED_HOST" || die "unexpected host: $HOGMAN_EXPECTED_HOST"
    download_and_install "$HOGMAN_EXPECTED_HOST" \
      "https://$HOGMAN_EXPECTED_HOST/join/dl/SHA256SUMS" \
      "https://$HOGMAN_EXPECTED_HOST/join/dl/$file" 0 && installed=1 || rc=$?
  else
    gh_base="https://github.com/galderwood/hogman/releases/latest/download"
    download_and_install "GitHub Releases" \
      "$gh_base/hogman-SHA256SUMS" \
      "$gh_base/$file" 1 && installed=1 || rc=$?
  fi
  if [ "$installed" != 1 ]; then
    case "$rc" in
      1) die "couldn't reach download server" ;;
      2) die "there's no hogman for $os $arch yet" ;;
      4) die "could not write $HOME/hogman (check permissions on $HOME)" ;;
      5) die "missing release signature; refusing to install unverified binary" ;;
      *) die "the download failed; try again" ;;
    esac
  fi
  say "✓ Installed $HOME/hogman"
  say "  Next: run ~/hogman join <code> (or ~/hogman join --server <code> for an always-on server)"
  exit 0
fi

# If run with no link or arguments on a machine that already has pens (and not
# explicitly pinned to a brand-new pen host via HOGMAN_EXPECTED_HOST), install
# ~/hogman and run `hogman update` instead of asking for an invite link.
if [ "$link_stdin" != 1 ] && [ -z "$link" ] && [ $# -eq 0 ] && [ "$has_pens" = 1 ] && { [ -z "${HOGMAN_EXPECTED_HOST:-}" ] || [ "$host_in_pens" = 1 ]; }; then
  say "• Existing Hogman pen(s) found on this computer — installing ~/hogman and running update"
  installed=0
  if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
    valid_host "$HOGMAN_EXPECTED_HOST" || die "unexpected host: $HOGMAN_EXPECTED_HOST"
    download_and_install "$HOGMAN_EXPECTED_HOST" \
      "https://$HOGMAN_EXPECTED_HOST/join/dl/SHA256SUMS" \
      "https://$HOGMAN_EXPECTED_HOST/join/dl/$file" 0 && installed=1 || true
  else
    if [ -n "$first_pen_host" ]; then
      download_and_install "$first_pen_host" \
        "https://$first_pen_host/join/dl/SHA256SUMS" \
        "https://$first_pen_host/join/dl/$file" 0 && installed=1 || true
    fi
    if [ "$installed" != 1 ]; then
      gh_base="https://github.com/galderwood/hogman/releases/latest/download"
      download_and_install "GitHub Releases" \
        "$gh_base/hogman-SHA256SUMS" \
        "$gh_base/$file" 1 && installed=1 || true
    fi
  fi
  [ "$installed" = 1 ] || die "could not download $file; try: curl -fsSL --tlsv1.2 --proto '=https' --proto-redir '=https' -o ~/hogman https://hogman.network/dl/$file && chmod +x ~/hogman && ~/hogman update"
  [ -e "$HOME/hogman-join" ] && say "  note: once updated, you can delete $HOME/hogman-join"
  say "  (to join another pen later, run: ~/hogman join '<code>' or ~/hogman join --server '<code>')"
  if have_tty; then
    exec "$HOME/hogman" update </dev/tty
  fi
  exec "$HOME/hogman" update
fi

if [ -z "$link" ]; then
  if [ "$link_stdin" = 1 ]; then
    have_tty || die "no terminal to ask for your setup link on; run ~/hogman share ... --link-stdin with the link on stdin"
    printf 'Paste your setup link (the full link, including everything after the #): ' >/dev/tty
  else
    have_tty || die "no terminal to ask for your invite link on; pass it: curl -fsSL <address>/start | sh -s -- '<link>'"
    printf 'Paste your invite link (the full link you were sent, including everything after the #): ' >/dev/tty
  fi
  IFS= read -r link </dev/tty || die "no link given"
fi
link="$(printf '%s' "$link" | tr -d ' \r\n\t')"

# Compact token form (t=<tok>, k=<key>, k=<key>&for=share, c=<code>, d=<code>,
# s=<code>, i=<code>) avoids repeating the gate hostname when the host is pinned
# via HOGMAN_BAKED_HOST or HOGMAN_EXPECTED_HOST.
# Short code form (<pen>/<code>) hard-pins to <pen>.gate.hogman.network;
# explicit <host>/<code> fails closed unless HOGMAN_EXPECTED_HOST matches <host>.
case "$link" in
  t=*|k=*)
    if [ -z "${HOGMAN_EXPECTED_HOST:-}" ]; then
      die "short token requires HOGMAN_EXPECTED_HOST; paste the full https://<host>/join#... link instead"
    fi
    valid_host "$HOGMAN_EXPECTED_HOST" || die "unexpected host: $HOGMAN_EXPECTED_HOST"
    _frag="$link"
    case "$_frag" in
      t=*)
        _tok="${_frag#t=}"
        ;;
      k=*\&for=share)
        _tok="${_frag#k=}"
        _tok="${_tok%&for=share}"
        ;;
      k=*)
        _tok="${_frag#k=}"
        ;;
    esac
    case "$_tok" in
      ""|*[!a-zA-Z0-9._-]*) die "that doesn't look like a Hogman invite link (invalid token)" ;;
    esac
    link="https://$HOGMAN_EXPECTED_HOST/join#$_frag"
    ;;
  c=*|d=*|s=*|i=*)
    _prefix="${link%%=*}"
    _raw_code="${link#*=}"
    if [ -z "${HOGMAN_EXPECTED_HOST:-}" ]; then
      die "short code requires HOGMAN_EXPECTED_HOST; paste the full https://<host>/join#${_prefix}=... link or <pen>/<code> instead"
    fi
    valid_host "$HOGMAN_EXPECTED_HOST" || die "unexpected host: $HOGMAN_EXPECTED_HOST"
    if ! canon_pen_code "$_raw_code"; then
      die "that doesn't look like a Hogman code (invalid code)"
    fi
    link="https://$HOGMAN_EXPECTED_HOST/join#${_prefix}=$_pen_code_fmt"
    ;;
  https://*|http://*)
    ;;
  */*)
    _left="${link%%/*}"
    _right="${link#*/}"
    case "$_right" in
      */*) ;;
      *)
        if canon_pen_code "$_right"; then
          case "$_left" in
            *.*|*:*)
              if [ -z "${HOGMAN_EXPECTED_HOST:-}" ]; then
                die "short pen code with an explicit host requires HOGMAN_EXPECTED_HOST; paste the full https://<host>/join#c=... link instead"
              fi
              valid_host "$_left" || die "the link's address looks wrong: $_left"
              _left_lc="$(printf '%s' "$_left" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
              _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
              if [ "$_left_lc" != "$_exp_lc" ]; then
                die "refusing link for $_left (expected $HOGMAN_EXPECTED_HOST)"
              fi
              _short_prefix="c"
              [ "${1:-}" = "share" ] && _short_prefix="s"
              link="https://$HOGMAN_EXPECTED_HOST/join#${_short_prefix}=$_pen_code_fmt"
              ;;
            *)
              _pen="$(printf '%s' "$_left" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
              case "$_pen" in
                ""|-*|*-|*[!0123456789abcdefghijklmnopqrstuvwxyz-]*)
                  die "that doesn't look like a Hogman pen code (invalid pen name)" ;;
              esac
              if [ "${#_pen}" -gt 63 ]; then
                die "that doesn't look like a Hogman pen code (pen name too long)"
              fi
              _short_prefix="c"
              [ "${1:-}" = "share" ] && _short_prefix="s"
              link="https://${_pen}.gate.hogman.network/join#${_short_prefix}=$_pen_code_fmt"
              ;;
          esac
        fi
        ;;
    esac
    ;;
esac

# https://<host>/join#t=... (invite), #k=... (device link), or #c=... (pen code).
case "$link" in
  https://*) ;;
  *) die "that doesn't look like a Hogman invite link (it starts https:// and contains /join#)" ;;
esac
host="${link#https://}"
host="${host%%/*}"
valid_host "$host" || die "the link's address looks wrong: $host"
# Anchor the path strictly to non-empty /join#[tkcdsi]=... on that exact host.
case "$link" in
  "https://$host/join#t=&"*|"https://$host/join#k=&"*)
    die "that doesn't look like a Hogman invite link (empty token)" ;;
  "https://$host/join#t="?*)
    _tok="${link#https://$host/join#t=}"
    case "$_tok" in
      ""|*[!a-zA-Z0-9._-]*) die "that doesn't look like a Hogman invite link (invalid token)" ;;
    esac
    ;;
  "https://$host/join#k="?*)
    _rest="${link#https://$host/join#k=}"
    _tok="${_rest%%&*}"
    if [ "$_rest" != "$_tok" ]; then
      case "${_rest#*&}" in
        for=share|fresh=1) ;;
        *) die "that doesn't look like a Hogman invite link (unexpected fragment parameters)" ;;
      esac
    fi
    case "$_tok" in
      ""|*[!a-zA-Z0-9._-]*) die "that doesn't look like a Hogman invite link (invalid token)" ;;
    esac
    ;;
  "https://$host/join#c="?*|"https://$host/join#d="?*|"https://$host/join#s="?*|"https://$host/join#i="?*)
    _frag="${link#https://$host/join#}"
    _prefix="${_frag%%=*}"
    _rest="${_frag#*=}"
    _code_only="${_rest%%&*}"
    if [ "$_rest" != "$_code_only" ]; then
      case "${_rest#*&}" in
        fresh=1) ;;
        *) die "that doesn't look like a Hogman code link (unexpected fragment parameters)" ;;
      esac
    fi
    if ! canon_pen_code "$_code_only"; then
      die "that doesn't look like a Hogman code (invalid code)"
    fi
    link="https://$host/join#${_prefix}=$_pen_code_fmt"
    ;;
  *) die "that doesn't look like a Hogman invite link (expected https://<host>/join#d=..., #s=..., #i=..., #c=..., #t=..., or #k=...)" ;;
esac
if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
  _host_lc="$(printf '%s' "$host" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
  _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
  if [ "$_host_lc" != "$_exp_lc" ]; then
    die "refusing link for $host (expected $HOGMAN_EXPECTED_HOST)"
  fi
fi

rc=0
download_and_install "$host" "https://$host/join/dl/SHA256SUMS" "https://$host/join/dl/$file" || rc=$?
case "$rc" in
  0) ;;
  1) die "couldn't reach https://$host" ;;
  2) die "there's no hogman for $os $arch yet" ;;
  4) die "could not write $HOME/hogman (check permissions on $HOME)" ;;
  5) die "missing release signature (https://$host/join/dl/SHA256SUMS.sig); refusing to install unverified binary" ;;
  *) die "the download failed; try again" ;;
esac

# Unless the caller passed an explicit subcommand (e.g. share, join) or --version,
# route through `hogman join` (or `hogman join --server` for server setup codes).
case "${1:-}" in
  ""|--*|-*)
    if [ "${1:-}" != "--version" ]; then
      case "$link" in
        *"/join#s="*|*"/join#k="*"for=share"*) set -- join --server "$@" ;;
        *) set -- join "$@" ;;
      esac
    fi
    ;;
esac

# When --link-stdin was requested, pass the link to hogman via stdin so it never
# appears in shell history or process argv.
if [ "$link_stdin" = 1 ]; then
  printf '%s\n' "$link" | "$HOME/hogman" "$@" --link-stdin
  exit $?
fi

# Give hogman the controlling terminal for interactive handle prompts (never asks for a password).
if have_tty; then
  exec "$HOME/hogman" "$@" "$link" </dev/tty
fi
exec "$HOME/hogman" "$@" "$link"
