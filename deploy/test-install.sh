#!/usr/bin/env bash
# Offline verification and end-to-end HTTPS test suite for Hogman V2 installers
# (`deploy/install.sh`, `deploy/install.ps1`) and 5-file pinned key parity (`R2-C1`).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

INSTALL_SH="$REPO/deploy/install.sh"
INSTALL_PS1="$REPO/deploy/install.ps1"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$*"
}

# ---------------------------------------------------------------------------
# 1. Static syntax, permissions, ASCII/LF, and 5-file pinned key parity checks
# ---------------------------------------------------------------------------
[ -x "$INSTALL_SH" ] || fail "deploy/install.sh must be executable (chmod 0755)"
sh -n "$INSTALL_SH" || fail "sh -n deploy/install.sh failed"
bash -n "$INSTALL_SH" || fail "bash -n deploy/install.sh failed"
pass "deploy/install.sh passes sh -n, bash -n, and executable check"

python3 -IB - "$REPO" <<'PY'
import base64
import pathlib
import re
import sys

repo = pathlib.Path(sys.argv[1])

def die(msg: str) -> None:
    sys.stderr.write(f"FAIL: {msg}\n")
    sys.exit(1)

# 1. deploy/install.ps1: strict 7-bit ASCII and LF-only line endings.
ps1_bytes = (repo / "deploy/install.ps1").read_bytes()
if b"\r" in ps1_bytes:
    die("deploy/install.ps1 must use LF-only line endings (found CR byte)")
bad_non_ascii = [(i, b) for i, b in enumerate(ps1_bytes) if b >= 0x80]
if bad_non_ascii:
    idx, val = bad_non_ascii[0]
    die(f"deploy/install.ps1 must be pure 7-bit ASCII (non-ASCII byte 0x{val:02x} at offset {idx})")
ps1_text = ps1_bytes.decode("ascii")
for req in (
    "[string]$Version",
    "[string]$BinDir",
    "[switch]$NoPath",
    "[switch]$Server",
    "note: -Server is no longer needed; hogman-hostd is now always installed.",
    "hogman-hostd-windows-",
    "hogman-hostd.exe",
    "HogmanInstallEd25519V2",
    "hogman-client-release-v2",
    "hogman-client-promote-v2",
    "ReparsePoint",
    'SetEnvironmentVariable("Path"',
):
    if req not in ps1_text:
        die(f"deploy/install.ps1 missing expected construct: {req!r}")

sh_text = (repo / "deploy/install.sh").read_text(encoding="utf-8")
for req in (
    "--server)",
    "note: --server is no longer needed; hogman-hostd is now always installed.",
):
    if req not in sh_text:
        die(f"deploy/install.sh missing expected construct: {req!r}")

# Reject insecure HTTP URLs or env-var verification/base-URL overrides in production installers.
for label, txt in (("deploy/install.sh", sh_text), ("deploy/install.ps1", ps1_text)):
    if "http://" in txt:
        die(f"{label} must not contain plaintext http:// URLs")
    for forbidden in ("HOGMAN_SKIP", "HOGMAN_ALLOW", "HOGMAN_BASE_URL", "HOGMAN_PUBKEY", "HOGMAN_RELEASE_URL"):
        if forbidden in txt:
            die(f"{label} contains forbidden env-var backdoor {forbidden!r}")
    if "hogman join" in txt:
        die(f"{label} must not direct users to removed 'hogman join' (use 'hogman knock')")
    for req_cmd in ("hogman knock", "hogman knock --server"):
        if req_cmd not in txt:
            die(f"{label} missing expected PO Box onboarding command {req_cmd!r}")

# 2. Extract pinned keys from crates/hogman-cli/src/update/verifier.rs.
verifier_rs = (repo / "crates/hogman-cli/src/update/verifier.rs").read_text(encoding="utf-8")

def extract_rust_const_strings(src: str, const_name: str) -> str:
    m = re.search(
        rf"pub const {re.escape(const_name)}:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
        src,
        re.DOTALL,
    )
    if not m:
        die(f"missing Rust constant {const_name} in verifier.rs")
    lits = re.findall(r'"([^"]+)"', m.group(1))
    if not lits:
        die(f"Rust constant {const_name} has no string literals")
    return "".join(lits)

rel_ed = extract_rust_const_strings(verifier_rs, "PINNED_ED25519_SPKI_B64")
rel_pq = extract_rust_const_strings(verifier_rs, "PINNED_MLDSA87_PUB_B64")
promo_ed = extract_rust_const_strings(verifier_rs, "PINNED_PROMOTION_ED25519_SPKI_B64")
promo_pq = extract_rust_const_strings(verifier_rs, "PINNED_PROMOTION_MLDSA87_PUB_B64")

if rel_ed == promo_ed:
    die("R2-C1 violated: PINNED_PROMOTION_ED25519_SPKI_B64 equals PINNED_ED25519_SPKI_B64")
if rel_pq == promo_pq:
    die("R2-C1 violated: PINNED_PROMOTION_MLDSA87_PUB_B64 equals PINNED_MLDSA87_PUB_B64")

for label, b64_val, want_len in (
    ("rel_ed", rel_ed, 44),
    ("promo_ed", promo_ed, 44),
    ("rel_pq", rel_pq, 2592),
    ("promo_pq", promo_pq, 2592),
):
    raw = base64.b64decode(b64_val, validate=True)
    if len(raw) != want_len:
        die(f"{label} decoded length {len(raw)} != expected {want_len}")

def extract_all_pem_bodies(text: str, marker: str) -> list[str]:
    pat = re.compile(
        rf"-----BEGIN {re.escape(marker)}-----(.*?)-----END {re.escape(marker)}-----",
        re.DOTALL,
    )
    return [re.sub(r"\s+", "", m.group(1)) for m in pat.finditer(text)]

# 3. Check .github/workflows/release.yml
rel_wf = (repo / ".github/workflows/release.yml").read_text(encoding="utf-8")
if extract_all_pem_bodies(rel_wf, "PUBLIC KEY") != [rel_ed]:
    die("release.yml Ed25519 PEM does not match PINNED_ED25519_SPKI_B64")
if extract_all_pem_bodies(rel_wf, "ML-DSA-87 PUBLIC KEY") != [rel_pq]:
    die("release.yml ML-DSA-87 PEM does not match PINNED_MLDSA87_PUB_B64")

# 4. Check .github/workflows/promote.yml
promo_wf = (repo / ".github/workflows/promote.yml").read_text(encoding="utf-8")
if extract_all_pem_bodies(promo_wf, "PUBLIC KEY") != [rel_ed, promo_ed, promo_ed]:
    die("promote.yml Ed25519 PEMs must match [release, promote, promote]")
if extract_all_pem_bodies(promo_wf, "ML-DSA-87 PUBLIC KEY") != [rel_pq, promo_pq, promo_pq]:
    die("promote.yml ML-DSA-87 PEMs must match [release, promote, promote]")
if "environment: promote" not in promo_wf or "environment: release" in promo_wf:
    die("promote.yml must use main-only `environment: promote` (not `environment: release`)")
for secret in ("PROMOTE_SIGNING_KEY", "PROMOTE_MLDSA87_KEY"):
    if secret not in promo_wf:
        die(f"promote.yml missing {secret}")
for old_secret in ("CORE_RELEASE_SIGNING_KEY", "CORE_RELEASE_MLDSA87_KEY"):
    if old_secret in promo_wf:
        die(f"promote.yml must not reference {old_secret}")

# 5. Check deploy/install.sh and deploy/install.ps1
def extract_var_pem(text: str, var_name: str) -> str:
    m = re.search(
        rf"{re.escape(var_name)}\s*=\s*(?:@'\n|')-----BEGIN PUBLIC KEY-----\n(.*?)\n-----END PUBLIC KEY-----(?:\n'@|')",
        text,
        re.DOTALL,
    )
    if not m:
        die(f"missing {var_name} PEM block")
    return re.sub(r"\s+", "", m.group(1))

if extract_var_pem(sh_text, "HOGMAN_RELEASE_ED25519_PUBKEYS_PEM") != rel_ed:
    die("deploy/install.sh release Ed25519 key does not match verifier.rs")
if extract_var_pem(sh_text, "HOGMAN_PROMOTION_ED25519_PUBKEYS_PEM") != promo_ed:
    die("deploy/install.sh promotion Ed25519 key does not match verifier.rs")
if extract_var_pem(ps1_text, "$HogmanReleaseEd25519PubKeysPEM") != rel_ed:
    die("deploy/install.ps1 release Ed25519 key does not match verifier.rs")
if extract_var_pem(ps1_text, "$HogmanPromotionEd25519PubKeysPEM") != promo_ed:
    die("deploy/install.ps1 promotion Ed25519 key does not match verifier.rs")

print("OK: 5-file pinned key parity verified (release != promotion across verifier.rs, release.yml, promote.yml, install.sh, install.ps1)")
PY
pass "deploy/install.ps1 7-bit ASCII/LF & 5-file pinned key parity verified"

if command -v pwsh >/dev/null 2>&1; then
  INSTALL_PS1_PATH="$INSTALL_PS1" pwsh -NoProfile -NonInteractive -Command '
    $tokens = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($env:INSTALL_PS1_PATH, [ref]$tokens, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
      foreach ($e in $errs) { [Console]::Error.WriteLine($e.ToString()) }
      exit 1
    }
  ' || fail "pwsh syntax check failed for deploy/install.ps1"
  pass "deploy/install.ps1 passes PowerShell AST parser check"
fi

# ---------------------------------------------------------------------------
# 2. End-to-end HTTPS tests for deploy/install.sh
# ---------------------------------------------------------------------------
OPENSSL_BIN="$(command -v openssl || true)"
if [ -z "$OPENSSL_BIN" ] || ! "$OPENSSL_BIN" pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
  fail "OpenSSL 3+ with pkeyutl -rawin is required on PATH to sign test fixtures"
fi

case "$(uname -s)" in
  Darwin) OS_NAME="darwin" ;;
  Linux)  OS_NAME="linux" ;;
  *) fail "unsupported test host OS: $(uname -s)" ;;
esac
case "$(uname -m)" in
  arm64|aarch64) ARCH_NAME="arm64" ;;
  x86_64|amd64)  ARCH_NAME="amd64" ;;
  *) fail "unsupported test host arch: $(uname -m)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256_hex() { sha256sum "$1" | awk '{print tolower($1)}'; }
else
  sha256_hex() { shasum -a 256 "$1" | awk '{print tolower($1)}'; }
fi

TMPDIR_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hogman-test-install.XXXXXX")"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMPDIR_ROOT"
}
trap cleanup EXIT

# Generate self-signed TLS cert for 127.0.0.1 and two distinct Ed25519 keypairs (release & promote).
"$OPENSSL_BIN" req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "$TMPDIR_ROOT/tls-key.pem" \
  -out "$TMPDIR_ROOT/tls-cert.pem" \
  -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMPDIR_ROOT/rel-priv.pem" >/dev/null 2>&1
"$OPENSSL_BIN" pkey -in "$TMPDIR_ROOT/rel-priv.pem" -pubout -out "$TMPDIR_ROOT/rel-pub.pem" >/dev/null 2>&1

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$TMPDIR_ROOT/promo-priv.pem" >/dev/null 2>&1
"$OPENSSL_BIN" pkey -in "$TMPDIR_ROOT/promo-priv.pem" -pubout -out "$TMPDIR_ROOT/promo-pub.pem" >/dev/null 2>&1

sign_domain() {
  local priv="$1" domain="$2" infile="$3" sigout="$4"
  local msg="$TMPDIR_ROOT/sign-msg.tmp"
  { printf '%s\n' "$domain"; cat "$infile"; } > "$msg"
  "$OPENSSL_BIN" pkeyutl -sign -inkey "$priv" -rawin -in "$msg" -out "$sigout"
  rm -f "$msg"
}

WWW="$TMPDIR_ROOT/www"
CLI_ASSET="hogman-${OS_NAME}-${ARCH_NAME}"
HOSTD_ASSET="hogman-hostd-${OS_NAME}-${ARCH_NAME}"

make_fake_bin() {
  local path="$1" label="$2"
  cat > "$path" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  printf '%s\n' "$label"
  exit 0
fi
printf 'unexpected args: %s\n' "\$*" >&2
exit 1
EOF
  chmod 0755 "$path"
}

build_case_tree() {
  local case_name="$1"
  local tag="$2"
  local ver="${tag#v}"
  local serial="$3"
  local include_promo="$4"
  local dir="$WWW/$case_name/releases/download/$tag"
  mkdir -p "$dir"

  make_fake_bin "$dir/$CLI_ASSET" "hogman $ver"
  make_fake_bin "$dir/$HOSTD_ASSET" "hogman-hostd $ver"

  local cli_sha hostd_sha
  cli_sha="$(sha256_hex "$dir/$CLI_ASSET")"
  hostd_sha="$(sha256_hex "$dir/$HOSTD_ASSET")"

  {
    printf '# hogman-release-version: %s\n' "$ver"
    printf '# hogman-release-serial: %s\n' "$serial"
    printf '%s  %s\n' "$cli_sha" "$CLI_ASSET"
    printf '%s  %s\n' "$hostd_sha" "$HOSTD_ASSET"
  } > "$dir/hogman-SHA256SUMS"

  sign_domain "$TMPDIR_ROOT/rel-priv.pem" "hogman-client-release-v2" \
    "$dir/hogman-SHA256SUMS" "$dir/hogman-SHA256SUMS.sig"

  if [ "$include_promo" = "1" ]; then
    local sums_sha
    sums_sha="$(sha256_hex "$dir/hogman-SHA256SUMS")"
    printf 'hogman-client-promote-v2\nversion=%s\nserial=%s\nsha256sums_sha256=%s\ndecision_ref=D-90\nstaging_signoff_ref=#4064\ncutover_decision_ref=D-99\n' \
      "$tag" "$serial" "$sums_sha" > "$dir/hogman-PROMOTION"
    sign_domain "$TMPDIR_ROOT/promo-priv.pem" "hogman-client-promote-v2" \
      "$dir/hogman-PROMOTION" "$dir/hogman-PROMOTION.sig"
  fi
}

# Build isolated fixture cases.
build_case_tree "good" "v0.2.0" "100" "1"
build_case_tree "good" "v0.2.0-rc.1" "99" "0"

# Case: corrupted release Ed25519 signature.
build_case_tree "bad-relsig" "v0.2.0" "100" "1"
python3 -IB - "$WWW/bad-relsig/releases/download/v0.2.0/hogman-SHA256SUMS.sig" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[0] ^= 0xFF
p.write_bytes(bytes(b))
PY

# Case: hogman-PROMOTION signed with the RELEASE key instead of the PROMOTION key (R2-C1).
build_case_tree "relkey-promo" "v0.2.0" "100" "1"
sign_domain "$TMPDIR_ROOT/rel-priv.pem" "hogman-client-promote-v2" \
  "$WWW/relkey-promo/releases/download/v0.2.0/hogman-PROMOTION" \
  "$WWW/relkey-promo/releases/download/v0.2.0/hogman-PROMOTION.sig"

# Case: hogman-PROMOTION with mismatched sha256sums_sha256 (validly signed by promotion key).
build_case_tree "bad-promosha" "v0.2.0" "100" "1"
python3 -IB - "$WWW/bad-promosha/releases/download/v0.2.0/hogman-PROMOTION" <<'PY'
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text(encoding="ascii")
m = re.search(r"sha256sums_sha256=([0-9a-f]{64})", txt)
assert m
orig = m.group(1)
flipped = ("0" if orig[0] != "0" else "1") + orig[1:]
p.write_text(txt.replace(orig, flipped), encoding="ascii")
PY
sign_domain "$TMPDIR_ROOT/promo-priv.pem" "hogman-client-promote-v2" \
  "$WWW/bad-promosha/releases/download/v0.2.0/hogman-PROMOTION" \
  "$WWW/bad-promosha/releases/download/v0.2.0/hogman-PROMOTION.sig"

# Case: tampered CLI binary bytes (SHA-256 mismatch against verified hogman-SHA256SUMS).
build_case_tree "bad-binsha" "v0.2.0" "100" "1"
printf '#!/bin/sh\necho tampered\n' > "$WWW/bad-binsha/releases/download/v0.2.0/$CLI_ASSET"

# Case: tampered hogman-hostd binary bytes (SHA-256 mismatch must fail before installing either binary).
build_case_tree "bad-hostdsha" "v0.2.0" "100" "1"
printf '#!/bin/sh\necho tampered-hostd\n' > "$WWW/bad-hostdsha/releases/download/v0.2.0/$HOSTD_ASSET"

# Start local HTTPS server with deterministic FIFO readiness signaling (zero sleep loops).
READY_FIFO="$TMPDIR_ROOT/server.ready"
mkfifo "$READY_FIFO"

python3 -IB - "$WWW" "$TMPDIR_ROOT/tls-cert.pem" "$TMPDIR_ROOT/tls-key.pem" "$READY_FIFO" <<'PY' &
import functools
import http.server
import pathlib
import ssl
import sys

root = pathlib.Path(sys.argv[1]).resolve()
cert = sys.argv[2]
key = sys.argv[3]
ready_fifo = sys.argv[4]

class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        # Simulate GitHub Releases 302 HTTPS redirect with an HTML body (>64 bytes)
        # for /latest/download/<asset> so --max-filesize regressions are caught.
        parts = self.path.lstrip("/").split("/")
        if len(parts) == 5 and parts[1] == "releases" and parts[2] == "latest" and parts[3] == "download":
            case_name, asset = parts[0], parts[4]
            target = f"https://127.0.0.1:{self.server.server_port}/{case_name}/releases/download/v0.2.0/{asset}"
            body = f'<html><body>You are being <a href="{target}">redirected</a>.</body></html>\n'.encode("ascii")
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

handler_cls = functools.partial(Handler, directory=str(root))
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(certfile=cert, keyfile=key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

with open(ready_fifo, "w", encoding="ascii") as fh:
    fh.write(f"READY {httpd.server_port}\n")
    fh.flush()

httpd.serve_forever()
PY
SERVER_PID=$!

IFS=' ' read -r ready_tag PORT < "$READY_FIFO"
[ "$ready_tag" = "READY" ] && [ -n "$PORT" ] || fail "HTTPS test server failed readiness handshake"

make_patched_installer() {
  local case_name="$1"
  local out_path="$2"
  python3 -IB - "$INSTALL_SH" "$out_path" \
    "https://127.0.0.1:${PORT}/${case_name}/releases" \
    "$TMPDIR_ROOT/rel-pub.pem" \
    "$TMPDIR_ROOT/promo-pub.pem" <<'PY'
import pathlib, re, sys

src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
dst = pathlib.Path(sys.argv[2])
base_url = sys.argv[3]
rel_pub = pathlib.Path(sys.argv[4]).read_text(encoding="ascii").strip()
promo_pub = pathlib.Path(sys.argv[5]).read_text(encoding="ascii").strip()

src, n0 = re.subn(
    r"HOGMAN_RELEASES_BASE_URL='https://github\.com/galderwood/hogman/releases'",
    f"HOGMAN_RELEASES_BASE_URL='{base_url}'",
    src,
)
assert n0 == 1, f"expected 1 base URL replacement, got {n0}"

src, n1 = re.subn(
    r"HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----'",
    f"HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='{rel_pub}'",
    src,
    flags=re.DOTALL,
)
assert n1 == 1, f"expected 1 release pubkey replacement, got {n1}"

src, n2 = re.subn(
    r"HOGMAN_PROMOTION_ED25519_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----'",
    f"HOGMAN_PROMOTION_ED25519_PUBKEYS_PEM='{promo_pub}'",
    src,
    flags=re.DOTALL,
)
assert n2 == 1, f"expected 1 promotion pubkey replacement, got {n2}"

dst.write_text(src, encoding="utf-8")
dst.chmod(0o755)
PY
}

GOOD_INST="$TMPDIR_ROOT/install-good.sh"
BAD_RELSIG_INST="$TMPDIR_ROOT/install-bad-relsig.sh"
RELKEY_PROMO_INST="$TMPDIR_ROOT/install-relkey-promo.sh"
BAD_PROMOSHA_INST="$TMPDIR_ROOT/install-bad-promosha.sh"
BAD_BINSHA_INST="$TMPDIR_ROOT/install-bad-binsha.sh"
BAD_HOSTDSHA_INST="$TMPDIR_ROOT/install-bad-hostdsha.sh"

make_patched_installer "good" "$GOOD_INST"
make_patched_installer "bad-relsig" "$BAD_RELSIG_INST"
make_patched_installer "relkey-promo" "$RELKEY_PROMO_INST"
make_patched_installer "bad-promosha" "$BAD_PROMOSHA_INST"
make_patched_installer "bad-binsha" "$BAD_BINSHA_INST"
make_patched_installer "bad-hostdsha" "$BAD_HOSTDSHA_INST"

export CURL_CA_BUNDLE="$TMPDIR_ROOT/tls-cert.pem"

# Test 1: Happy path (`latest` installs BOTH hogman and hogman-hostd by default + idempotent .zshrc update).
H1="$TMPDIR_ROOT/home1"
mkdir -p "$H1"
out1="$(HOME="$H1" SHELL="/bin/zsh" sh "$GOOD_INST")"
[ -x "$H1/.local/bin/hogman" ] || fail "Test 1: hogman not installed"
[ -x "$H1/.local/bin/hogman-hostd" ] || fail "Test 1: hogman-hostd not installed by default"
[ "$("$H1/.local/bin/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 1: unexpected hogman --version output"
[ "$("$H1/.local/bin/hogman-hostd" --version)" = "hogman-hostd 0.2.0" ] || fail "Test 1: unexpected hogman-hostd --version output"
[ -f "$H1/.zshrc" ] || fail "Test 1: .zshrc not created"
cnt1="$(grep -Fxc 'export PATH="$HOME/.local/bin:$PATH"' "$H1/.zshrc")"
[ "$cnt1" = "1" ] || fail "Test 1: expected 1 PATH line in .zshrc, got $cnt1"
printf '%s\n' "$out1" | grep -Fq "hogman knock" || fail "Test 1: next steps missing 'hogman knock': $out1"
printf '%s\n' "$out1" | grep -Fq "hogman knock --server" || fail "Test 1: next steps missing 'hogman knock --server': $out1"
if printf '%s\n' "$out1" | grep -Fq "hogman join"; then
  fail "Test 1: next steps must not direct users to removed 'hogman join': $out1"
fi

# Re-run to verify idempotent rc update and clean in-place replacement of both binaries.
HOME="$H1" SHELL="/bin/zsh" sh "$GOOD_INST" >/dev/null
cnt2="$(grep -Fxc 'export PATH="$HOME/.local/bin:$PATH"' "$H1/.zshrc")"
[ "$cnt2" = "1" ] || fail "Test 1: .zshrc PATH line duplicated on re-run ($cnt2)"
[ "$("$H1/.local/bin/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 1: hogman --version failed after re-run"
[ "$("$H1/.local/bin/hogman-hostd" --version)" = "hogman-hostd 0.2.0" ] || fail "Test 1: hogman-hostd --version failed after re-run"
[ ! -e "$H1/.local/bin/hogman.old" ] || fail "Test 1: hogman.old backup must be cleaned up after successful re-run"
pass "Test 1: happy path latest install installs hogman + hogman-hostd by default with idempotent .zshrc update"

# Test 2: Custom --bin-dir + --no-path installs both binaries, and legacy --server is a no-op with note.
H2="$TMPDIR_ROOT/home2"
B2="$TMPDIR_ROOT/custom-bin"
mkdir -p "$H2"
HOME="$H2" SHELL="/bin/zsh" sh "$GOOD_INST" --bin-dir "$B2" --no-path >/dev/null
[ -x "$B2/hogman" ] || fail "Test 2: hogman not installed in custom --bin-dir"
[ -x "$B2/hogman-hostd" ] || fail "Test 2: hogman-hostd not installed in custom --bin-dir"
[ "$("$B2/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 2: hogman --version mismatch"
[ "$("$B2/hogman-hostd" --version)" = "hogman-hostd 0.2.0" ] || fail "Test 2: hogman-hostd --version mismatch"
[ ! -e "$H2/.zshrc" ] || fail "Test 2: --no-path must not create .zshrc"
B2_SRV="$TMPDIR_ROOT/legacy-server"
out_srv="$(HOME="$H2" SHELL="/bin/zsh" sh "$GOOD_INST" --server --bin-dir "$B2_SRV" --no-path)" \
  || fail "Test 2: legacy --server flag must succeed as a no-op"
printf '%s\n' "$out_srv" | grep -Fq "note: --server is no longer needed; hogman-hostd is now always installed." \
  || fail "Test 2: --server did not print deprecation note: $out_srv"
[ -x "$B2_SRV/hogman" ] && [ -x "$B2_SRV/hogman-hostd" ] \
  || fail "Test 2: --server no-op must install both hogman and hogman-hostd"
pass "Test 2: --bin-dir + --no-path and legacy --server no-op install hogman and hogman-hostd cleanly"

# Test 3: --version v0.2.0-rc.1 (prerelease without hogman-PROMOTION) and explicit --version v0.2.0.
B3="$TMPDIR_ROOT/rc-bin"
HOME="$H2" sh "$GOOD_INST" --version v0.2.0-rc.1 --bin-dir "$B3" --no-path >/dev/null
[ "$("$B3/hogman" --version)" = "hogman 0.2.0-rc.1" ] || fail "Test 3: prerelease hogman --version mismatch"
[ "$("$B3/hogman-hostd" --version)" = "hogman-hostd 0.2.0-rc.1" ] || fail "Test 3: prerelease hogman-hostd --version mismatch"
HOME="$H2" sh "$GOOD_INST" --version v0.2.0 --bin-dir "$B3" --no-path >/dev/null
[ "$("$B3/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 3: explicit v0.2.0 hogman --version mismatch"
[ "$("$B3/hogman-hostd" --version)" = "hogman-hostd 0.2.0" ] || fail "Test 3: explicit v0.2.0 hogman-hostd --version mismatch"
pass "Test 3: --version v0.2.0-rc.1 (no hogman-PROMOTION) and --version v0.2.0 install both binaries"

# Test 4: Bad release Ed25519 signature fails closed.
B4="$TMPDIR_ROOT/bad-relsig-bin"
if HOME="$H2" sh "$BAD_RELSIG_INST" --bin-dir "$B4" --no-path >/dev/null 2>&1; then
  fail "Test 4: bad release signature must fail closed"
fi
[ ! -e "$B4/hogman" ] && [ ! -e "$B4/hogman-hostd" ] || fail "Test 4: binaries must not be installed on bad release sig"
pass "Test 4: bad release Ed25519 signature fails closed"

# Test 5: Release-key-signed hogman-PROMOTION fails closed (R2-C1 key separation).
B5="$TMPDIR_ROOT/relkey-promo-bin"
if HOME="$H2" sh "$RELKEY_PROMO_INST" --bin-dir "$B5" --no-path >/dev/null 2>&1; then
  fail "Test 5: release-key-signed hogman-PROMOTION must fail closed (R2-C1)"
fi
[ ! -e "$B5/hogman" ] && [ ! -e "$B5/hogman-hostd" ] || fail "Test 5: binaries must not be installed when promotion signed by release key"
pass "Test 5: release-key-signed hogman-PROMOTION fails closed (R2-C1)"

# Test 6: hogman-PROMOTION with mismatched sha256sums_sha256 fails closed.
B6="$TMPDIR_ROOT/bad-promosha-bin"
if HOME="$H2" sh "$BAD_PROMOSHA_INST" --bin-dir "$B6" --no-path >/dev/null 2>&1; then
  fail "Test 6: mismatched sha256sums_sha256 in hogman-PROMOTION must fail closed"
fi
[ ! -e "$B6/hogman" ] && [ ! -e "$B6/hogman-hostd" ] || fail "Test 6: binaries must not be installed on promotion sha256 mismatch"
pass "Test 6: mismatched hogman-PROMOTION sha256sums_sha256 fails closed"

# Test 7: Tampered hogman or hogman-hostd binary SHA-256 fails closed without installing either binary.
B7="$TMPDIR_ROOT/bad-binsha-bin"
if HOME="$H2" sh "$BAD_BINSHA_INST" --bin-dir "$B7" --no-path >/dev/null 2>&1; then
  fail "Test 7: tampered hogman binary SHA-256 must fail closed"
fi
[ ! -e "$B7/hogman" ] && [ ! -e "$B7/hogman-hostd" ] || fail "Test 7: tampered hogman binary must not install anything"

B7H="$TMPDIR_ROOT/bad-hostdsha-bin"
if HOME="$H2" sh "$BAD_HOSTDSHA_INST" --bin-dir "$B7H" --no-path >/dev/null 2>&1; then
  fail "Test 7: tampered hogman-hostd binary SHA-256 must fail closed"
fi
[ ! -e "$B7H/hogman" ] && [ ! -e "$B7H/hogman-hostd" ] || fail "Test 7: tampered hogman-hostd must fail before installing hogman"
pass "Test 7: tampered hogman and hogman-hostd binary SHA-256 both fail closed"

# Test 8: Invalid --version tags fail closed (traversal, legacy V1 CalVer, double dot).
B8="$TMPDIR_ROOT/bad-ver-bin"
for bad_ver in "../bad" "v2026.12.14-f943754" "v0.2..0" "0.2.0"; do
  if HOME="$H2" sh "$GOOD_INST" --version "$bad_ver" --bin-dir "$B8" --no-path >/dev/null 2>&1; then
    fail "Test 8: invalid --version '$bad_ver' must fail closed"
  fi
done
[ ! -e "$B8/hogman" ] || fail "Test 8: no binary should be installed for invalid --version"
pass "Test 8: invalid --version tags (../bad, v2026.12.14-f943754, v0.2..0, 0.2.0) fail closed"

# Test 9: Symlink --bin-dir, symlink target binary, and symlink shell rc protections.
REAL_DIR="$TMPDIR_ROOT/real-dir"
LINK_DIR="$TMPDIR_ROOT/link-dir"
mkdir -p "$REAL_DIR"
ln -s "$REAL_DIR" "$LINK_DIR"
if HOME="$H2" sh "$GOOD_INST" --bin-dir "$LINK_DIR" --no-path >/dev/null 2>&1; then
  fail "Test 9: symlink --bin-dir must fail closed"
fi
[ ! -e "$REAL_DIR/hogman" ] || fail "Test 9: symlink --bin-dir wrote through symlink"

B9="$TMPDIR_ROOT/symlink-bin"
DECOY="$TMPDIR_ROOT/decoy-target"
mkdir -p "$B9"
printf 'keep-me\n' > "$DECOY"
ln -s "$DECOY" "$B9/hogman"
if HOME="$H2" sh "$GOOD_INST" --bin-dir "$B9" --no-path >/dev/null 2>&1; then
  fail "Test 9: symlink target hogman binary must fail closed"
fi
[ "$(cat "$DECOY")" = "keep-me" ] || fail "Test 9: symlink target hogman binary was clobbered"

B9H="$TMPDIR_ROOT/symlink-hostd-bin"
mkdir -p "$B9H"
ln -s "$DECOY" "$B9H/hogman-hostd"
if HOME="$H2" sh "$GOOD_INST" --bin-dir "$B9H" --no-path >/dev/null 2>&1; then
  fail "Test 9: symlink target hogman-hostd binary must fail closed"
fi
[ "$(cat "$DECOY")" = "keep-me" ] || fail "Test 9: symlink target hogman-hostd binary was clobbered"
[ ! -e "$B9H/hogman" ] || fail "Test 9: hogman must not install when hogman-hostd target is a symlink"

H9="$TMPDIR_ROOT/home9"
RC_DECOY="$TMPDIR_ROOT/rc-decoy"
mkdir -p "$H9"
printf 'rc-keep\n' > "$RC_DECOY"
ln -s "$RC_DECOY" "$H9/.zshrc"
HOME="$H9" SHELL="/bin/zsh" sh "$GOOD_INST" >/dev/null
[ -x "$H9/.local/bin/hogman" ] || fail "Test 9: hogman should still install when .zshrc is a symlink"
[ -x "$H9/.local/bin/hogman-hostd" ] || fail "Test 9: hogman-hostd should still install when .zshrc is a symlink"
[ "$(cat "$RC_DECOY")" = "rc-keep" ] || fail "Test 9: symlink .zshrc must never be written through"
pass "Test 9: symlink --bin-dir, symlink hogman/hogman-hostd binaries, and symlink .zshrc protections verified"

# Test 10: On macOS, explicitly exercise the stock LibreSSL -> JXA BigInt RFC 8032 verifier fallback!
if [ "$OS_NAME" = "darwin" ]; then
  STOCK_PATH="/usr/bin:/bin:/usr/sbin:/sbin"
  if /usr/bin/openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    # Even if future macOS adds -rawin to /usr/bin/openssl, test with a no-openssl PATH!
    JXA_BIN_WRAP="$TMPDIR_ROOT/jxa-path"
    mkdir -p "$JXA_BIN_WRAP"
    for cmd in sh cat chmod cp curl dd grep mkdir mktemp mv od printf rm sed tail tr uname wc; do
      p="$(PATH="$STOCK_PATH" command -v "$cmd" || true)"
      [ -n "$p" ] && ln -s "$p" "$JXA_BIN_WRAP/$cmd"
    done
    JXA_PATH="$JXA_BIN_WRAP"
  else
    JXA_PATH="$STOCK_PATH"
  fi

  B10="$TMPDIR_ROOT/jxa-bin"
  PATH="$JXA_PATH" HOME="$H2" sh "$GOOD_INST" --bin-dir "$B10" --no-path >/dev/null \
    || fail "Test 10: macOS JXA BigInt verifier failed on valid domain-separated release+promotion signatures"
  [ "$("$B10/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 10: JXA installed hogman --version mismatch"
  [ "$("$B10/hogman-hostd" --version)" = "hogman-hostd 0.2.0" ] || fail "Test 10: JXA installed hogman-hostd --version mismatch"

  B10_BAD1="$TMPDIR_ROOT/jxa-bad-relsig"
  if PATH="$JXA_PATH" HOME="$H2" sh "$BAD_RELSIG_INST" --bin-dir "$B10_BAD1" --no-path >/dev/null 2>&1; then
    fail "Test 10: macOS JXA BigInt verifier must reject bad release signature"
  fi
  [ ! -e "$B10_BAD1/hogman" ] && [ ! -e "$B10_BAD1/hogman-hostd" ] || fail "Test 10: JXA bad release sig installed binaries"

  B10_BAD2="$TMPDIR_ROOT/jxa-relkey-promo"
  if PATH="$JXA_PATH" HOME="$H2" sh "$RELKEY_PROMO_INST" --bin-dir "$B10_BAD2" --no-path >/dev/null 2>&1; then
    fail "Test 10: macOS JXA BigInt verifier must reject release-key-signed promotion"
  fi
  [ ! -e "$B10_BAD2/hogman" ] && [ ! -e "$B10_BAD2/hogman-hostd" ] || fail "Test 10: JXA release-key-signed promotion installed binaries"

  pass "Test 10: macOS stock JXA BigInt RFC 8032 verifier fallback (happy + bad release sig + R2-C1 promo key separation)"
fi

printf '\nALL INSTALLER TESTS PASSED.\n'
