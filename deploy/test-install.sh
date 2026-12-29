#!/usr/bin/env bash
# Offline verification and end-to-end HTTPS test suite for Hogman V2 installers
# (`deploy/install.sh`, `deploy/install.ps1`) and 5-file pinned key parity (`R2-C1`).
set -euo pipefail

# Isolate from host/CI-runner XDG_CONFIG_HOME (e.g. GitHub Actions ubuntu-24.04 exports
# XDG_CONFIG_HOME=/home/runner/.config), which would otherwise override HOME="$H*" when
# deploy/install.sh resolves per-user systemd unit paths on Linux.
unset XDG_CONFIG_HOME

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
    "note: -Server is no longer needed; hosting is now built into the single hogman binary.",
    "hogman-windows-",
    "hogman-hostd.exe",
    "Retire-LegacyUserHostd",
    "Remove-StaleSiblingHostd",
    r"\HogmanHostd",
    "HOGMAN_NO_SERVICE",
    "HogmanInstallEd25519V2",
    "hogman-client-release-v2",
    "hogman-client-promote-v2",
    "ReparsePoint",
    'SetEnvironmentVariable("Path"',
    "$EndWaitAttempts = 25",
    "$EndWaitIntervalMs = 200",
    "Start-Sleep -Milliseconds $EndWaitIntervalMs",
    "HostdWasInstalled",
    "$cutover.HostdWasRunning -or $cutover.HostdWasInstalled -or $cutover.DaemonWasRunning -or $cutover.DaemonWasInstalled",
    "System.Security.Cryptography.RandomNumberGenerator",
    ".hogman-old-",
    "Remove-StaleBackupBinaries",
    "Update-NativeHostBinaryIfPresent",
    "hogman-native-host.exe",
    "Get-ScheduledTask",
    "Schedule.Service",
    "System.StringComparer]::Ordinal",
    "-cmatch",
):
    if req not in ps1_text:
        die(f"deploy/install.ps1 missing expected construct: {req!r}")
if '$TargetPath + ".old"' in ps1_text:
    die("deploy/install.ps1 must use random .hogman-old-<random>.exe backups instead of fixed .old")
if "hogman-hostd-windows-" in ps1_text:
    die("deploy/install.ps1 must not download retired hogman-hostd-windows-* release assets")

sh_text = (repo / "deploy/install.sh").read_text(encoding="utf-8")
if re.search(r"file_owner_uid[^\n]*\|\|\s*true", sh_text):
    die("deploy/install.sh must fail closed on file_owner_uid errors (no '|| true')")
for req in (
    "--server)",
    "note: --server is no longer needed; hosting is now built into the single hogman binary.",
    "retire_legacy_user_hostd",
    "remove_stale_sibling_hostd",
    "HOGMAN_NO_SERVICE",
):
    if req not in sh_text:
        die(f"deploy/install.sh missing expected construct: {req!r}")
if "hogman-hostd-${os}" in sh_text:
    die("deploy/install.sh must not download retired hogman-hostd-${os}-${arch} release assets")
if "/etc/systemd/system" in sh_text and "NEVER touch system-wide /etc/systemd/system" not in sh_text:
    die("deploy/install.sh must never modify /etc/systemd/system units")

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
    if "hogman init --pen <name> --handle <you>" in txt:
        die(f"{label} must not direct users to flag-heavy 'hogman init --pen <name> --handle <you>' (use 'hogman init')")
    if '  Create a new pen:             hogman init"' not in txt:
        die(f"{label} missing expected 'Create a new pen:             hogman init' next step")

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

# No-op service manager stubs for Tests 1-10 so running test-install.sh never
# inspects or modifies the test host's real launchd/systemd services.
NOOP_SVC_BIN="$TMPDIR_ROOT/noop-svc-bin"
mkdir -p "$NOOP_SVC_BIN"
cat > "$NOOP_SVC_BIN/launchctl" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "print" ]; then
  echo "Could not find service" >&2
  exit 113
fi
exit 0
EOF
chmod 0755 "$NOOP_SVC_BIN/launchctl"
cat > "$NOOP_SVC_BIN/systemctl" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$NOOP_SVC_BIN/systemctl"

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

make_cutover_fake_bin() {
  local path="$1" label="$2"
  cat > "$path" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  printf '%s\n' "$label"
  exit 0
fi
if [ "\${1:-}" = "service" ]; then
  action="\${2:-}"
  if [ -n "\${CUTOVER_EXPECT_ABSENT_BIN:-}" ] && [ -e "\$CUTOVER_EXPECT_ABSENT_BIN" ]; then
    [ -n "\${CUTOVER_EVENT_LOG:-}" ] && printf 'ORDER_VIOLATION:stale_hostd_bin_still_present_during_service_%s\n' "\$action" >> "\$CUTOVER_EVENT_LOG"
    exit 91
  fi
  if [ -n "\${CUTOVER_EXPECT_ABSENT_UNIT:-}" ] && [ -e "\$CUTOVER_EXPECT_ABSENT_UNIT" ]; then
    [ -n "\${CUTOVER_EVENT_LOG:-}" ] && printf 'ORDER_VIOLATION:legacy_unit_still_present_during_service_%s\n' "\$action" >> "\$CUTOVER_EVENT_LOG"
    exit 92
  fi
  [ -n "\${CUTOVER_EVENT_LOG:-}" ] && printf 'STEP3_SERVICE_%s\n' "\$action" >> "\$CUTOVER_EVENT_LOG"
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
  local bin_mode="${5:-basic}"
  local dir="$WWW/$case_name/releases/download/$tag"
  mkdir -p "$dir"

  if [ "$bin_mode" = "cutover" ]; then
    make_cutover_fake_bin "$dir/$CLI_ASSET" "hogman $ver"
  else
    make_fake_bin "$dir/$CLI_ASSET" "hogman $ver"
  fi

  local cli_sha
  cli_sha="$(sha256_hex "$dir/$CLI_ASSET")"

  {
    printf '# hogman-release-version: %s\n' "$ver"
    printf '# hogman-release-serial: %s\n' "$serial"
    printf '%s  %s\n' "$cli_sha" "$CLI_ASSET"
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

# Build isolated fixture cases (strictly single-binary hogman).
build_case_tree "good" "v0.2.0" "100" "1"
build_case_tree "good" "v0.2.0-rc.1" "99" "0"
build_case_tree "cutover" "v0.2.0" "100" "1" "cutover"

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

# Case: low-speed stalled binary download on attempt 1, full speed on attempt 2 (Test 14).
build_case_tree "stall-once" "v0.2.0" "100" "1"
python3 -IB - "$WWW/stall-once/releases/download/v0.2.0/$CLI_ASSET" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
# Pad fake shell script with comments (~256 KiB) so attempt 1 trickles long enough to trip speed limit.
body = p.read_text(encoding="utf-8")
pad = ("#" + "x" * 1022 + "\n") * 256
p.write_text(body + pad, encoding="utf-8")
p.chmod(0o755)
PY
STALL_CLI_SHA="$(sha256_hex "$WWW/stall-once/releases/download/v0.2.0/$CLI_ASSET")"
{
  printf '# hogman-release-version: 0.2.0\n'
  printf '# hogman-release-serial: 100\n'
  printf '%s  %s\n' "$STALL_CLI_SHA" "$CLI_ASSET"
} > "$WWW/stall-once/releases/download/v0.2.0/hogman-SHA256SUMS"
sign_domain "$TMPDIR_ROOT/rel-priv.pem" "hogman-client-release-v2" \
  "$WWW/stall-once/releases/download/v0.2.0/hogman-SHA256SUMS" \
  "$WWW/stall-once/releases/download/v0.2.0/hogman-SHA256SUMS.sig"
STALL_SUMS_SHA="$(sha256_hex "$WWW/stall-once/releases/download/v0.2.0/hogman-SHA256SUMS")"
printf 'hogman-client-promote-v2\nversion=v0.2.0\nserial=100\nsha256sums_sha256=%s\ndecision_ref=D-90\nstaging_signoff_ref=#4064\ncutover_decision_ref=D-99\n' \
  "$STALL_SUMS_SHA" > "$WWW/stall-once/releases/download/v0.2.0/hogman-PROMOTION"
sign_domain "$TMPDIR_ROOT/promo-priv.pem" "hogman-client-promote-v2" \
  "$WWW/stall-once/releases/download/v0.2.0/hogman-PROMOTION" \
  "$WWW/stall-once/releases/download/v0.2.0/hogman-PROMOTION.sig"

# Start local HTTPS server with deterministic FIFO readiness signaling (zero sleep loops).
READY_FIFO="$TMPDIR_ROOT/server.ready"
mkfifo "$READY_FIFO"

python3 -IB - "$WWW" "$TMPDIR_ROOT/tls-cert.pem" "$TMPDIR_ROOT/tls-key.pem" "$READY_FIFO" <<'PY' &
import functools
import http.server
import pathlib
import ssl
import sys
import threading
import time

root = pathlib.Path(sys.argv[1]).resolve()
cert = sys.argv[2]
key = sys.argv[3]
ready_fifo = sys.argv[4]
stall_lock = threading.Lock()
stall_counts = {}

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
        # Simulate a stalled ~256 B/s GitHub CDN stream on attempt 1 of stall-once binary,
        # then full speed on attempt 2+.
        if (
            len(parts) == 5
            and parts[0] == "stall-once"
            and parts[1] == "releases"
            and parts[2] == "download"
            and parts[4].startswith("hogman-")
            and not parts[4].startswith("hogman-SHA256SUMS")
            and not parts[4].startswith("hogman-PROMOTION")
        ):
            with stall_lock:
                n = stall_counts.get(self.path, 0) + 1
                stall_counts[self.path] = n
            if n == 1:
                fpath = (root / self.path.lstrip("/")).resolve()
                data = fpath.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                off = 0
                try:
                    while off < len(data):
                        chunk = data[off : off + 64]
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        off += len(chunk)
                        time.sleep(0.25)
                except OSError:
                    pass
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
  local fast_speed_time="${3:-}"
  python3 -IB - "$INSTALL_SH" "$out_path" \
    "https://127.0.0.1:${PORT}/${case_name}/releases" \
    "$TMPDIR_ROOT/rel-pub.pem" \
    "$TMPDIR_ROOT/promo-pub.pem" \
    "$fast_speed_time" <<'PY'
import pathlib, re, sys

src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
dst = pathlib.Path(sys.argv[2])
base_url = sys.argv[3]
rel_pub = pathlib.Path(sys.argv[4]).read_text(encoding="ascii").strip()
promo_pub = pathlib.Path(sys.argv[5]).read_text(encoding="ascii").strip()
fast_speed_time = sys.argv[6]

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

# Keep bootout poll fast in unit tests while still exercising bounded retries (3 x 0.05s).
src, n3 = re.subn(r"BOOTOUT_WAIT_ATTEMPTS=25", "BOOTOUT_WAIT_ATTEMPTS=3", src)
assert n3 == 1, f"expected 1 BOOTOUT_WAIT_ATTEMPTS replacement, got {n3}"
src, n4 = re.subn(r"BOOTOUT_WAIT_INTERVAL=0\.2", "BOOTOUT_WAIT_INTERVAL=0.05", src)
assert n4 == 1, f"expected 1 BOOTOUT_WAIT_INTERVAL replacement, got {n4}"

if fast_speed_time:
    src, n5 = re.subn(r"DOWNLOAD_SPEED_TIME=10", f"DOWNLOAD_SPEED_TIME={fast_speed_time}", src)
    assert n5 == 1, f"expected 1 DOWNLOAD_SPEED_TIME replacement, got {n5}"

dst.write_text(src, encoding="utf-8")
dst.chmod(0o755)
PY
}

GOOD_INST="$TMPDIR_ROOT/install-good.sh"
CUTOVER_INST="$TMPDIR_ROOT/install-cutover.sh"
STALL_INST="$TMPDIR_ROOT/install-stall.sh"
BAD_RELSIG_INST="$TMPDIR_ROOT/install-bad-relsig.sh"
RELKEY_PROMO_INST="$TMPDIR_ROOT/install-relkey-promo.sh"
BAD_PROMOSHA_INST="$TMPDIR_ROOT/install-bad-promosha.sh"
BAD_BINSHA_INST="$TMPDIR_ROOT/install-bad-binsha.sh"

make_patched_installer "good" "$GOOD_INST"
make_patched_installer "cutover" "$CUTOVER_INST"
make_patched_installer "stall-once" "$STALL_INST" "1"
make_patched_installer "bad-relsig" "$BAD_RELSIG_INST"
make_patched_installer "relkey-promo" "$RELKEY_PROMO_INST"
make_patched_installer "bad-promosha" "$BAD_PROMOSHA_INST"
make_patched_installer "bad-binsha" "$BAD_BINSHA_INST"

export CURL_CA_BUNDLE="$TMPDIR_ROOT/tls-cert.pem"
SAFE_PATH="$NOOP_SVC_BIN:$PATH"

# Test 1: Happy path (`latest` installs strictly single-binary hogman + idempotent .zshrc update).
H1="$TMPDIR_ROOT/home1"
mkdir -p "$H1"
out1="$(PATH="$SAFE_PATH" HOME="$H1" SHELL="/bin/zsh" sh "$GOOD_INST")"
[ -x "$H1/.local/bin/hogman" ] || fail "Test 1: hogman not installed"
[ ! -e "$H1/.local/bin/hogman-hostd" ] || fail "Test 1: standalone hogman-hostd must not be installed"
[ "$("$H1/.local/bin/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 1: unexpected hogman --version output"
[ -f "$H1/.zshrc" ] || fail "Test 1: .zshrc not created"
cnt1="$(grep -Fxc 'export PATH="$HOME/.local/bin:$PATH"' "$H1/.zshrc")"
[ "$cnt1" = "1" ] || fail "Test 1: expected 1 PATH line in .zshrc, got $cnt1"
printf '%s\n' "$out1" | grep -Fxq "  Create a new pen:             hogman init" || fail "Test 1: next steps missing 'hogman init': $out1"
if printf '%s\n' "$out1" | grep -Fq -- "--pen <name> --handle <you>"; then
  fail "Test 1: next steps must not include stale '--pen <name> --handle <you>' flags: $out1"
fi
printf '%s\n' "$out1" | grep -Fq "hogman knock" || fail "Test 1: next steps missing 'hogman knock': $out1"
printf '%s\n' "$out1" | grep -Fq "hogman knock --server" || fail "Test 1: next steps missing 'hogman knock --server': $out1"
if printf '%s\n' "$out1" | grep -Fq "hogman join"; then
  fail "Test 1: next steps must not direct users to removed 'hogman join': $out1"
fi

# Re-run to verify idempotent rc update and clean in-place replacement.
PATH="$SAFE_PATH" HOME="$H1" SHELL="/bin/zsh" sh "$GOOD_INST" >/dev/null
cnt2="$(grep -Fxc 'export PATH="$HOME/.local/bin:$PATH"' "$H1/.zshrc")"
[ "$cnt2" = "1" ] || fail "Test 1: .zshrc PATH line duplicated on re-run ($cnt2)"
[ "$("$H1/.local/bin/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 1: hogman --version failed after re-run"
[ ! -e "$H1/.local/bin/hogman-hostd" ] || fail "Test 1: hogman-hostd must remain absent after re-run"
pass "Test 1: happy path latest install installs strictly single-binary hogman with idempotent .zshrc update"

# Test 2: Custom --bin-dir + --no-path installs single hogman binary, and legacy --server is a no-op with note.
H2="$TMPDIR_ROOT/home2"
B2="$TMPDIR_ROOT/custom-bin"
mkdir -p "$H2"
PATH="$SAFE_PATH" HOME="$H2" SHELL="/bin/zsh" sh "$GOOD_INST" --bin-dir "$B2" --no-path >/dev/null
[ -x "$B2/hogman" ] || fail "Test 2: hogman not installed in custom --bin-dir"
[ ! -e "$B2/hogman-hostd" ] || fail "Test 2: standalone hogman-hostd must not be installed"
[ "$("$B2/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 2: hogman --version mismatch"
[ ! -e "$H2/.zshrc" ] || fail "Test 2: --no-path must not create .zshrc"
B2_SRV="$TMPDIR_ROOT/legacy-server"
out_srv="$(PATH="$SAFE_PATH" HOME="$H2" SHELL="/bin/zsh" sh "$GOOD_INST" --server --bin-dir "$B2_SRV" --no-path)" \
  || fail "Test 2: legacy --server flag must succeed as a no-op"
printf '%s\n' "$out_srv" | grep -Fq "note: --server is no longer needed; hosting is now built into the single hogman binary." \
  || fail "Test 2: --server did not print deprecation note: $out_srv"
[ -x "$B2_SRV/hogman" ] && [ ! -e "$B2_SRV/hogman-hostd" ] \
  || fail "Test 2: --server no-op must install strictly single hogman binary"
pass "Test 2: --bin-dir + --no-path and legacy --server no-op install single hogman binary cleanly"

# Test 3: --version v0.2.0-rc.1 (prerelease without hogman-PROMOTION) and explicit --version v0.2.0.
B3="$TMPDIR_ROOT/rc-bin"
PATH="$SAFE_PATH" HOME="$H2" sh "$GOOD_INST" --version v0.2.0-rc.1 --bin-dir "$B3" --no-path >/dev/null
[ "$("$B3/hogman" --version)" = "hogman 0.2.0-rc.1" ] || fail "Test 3: prerelease hogman --version mismatch"
[ ! -e "$B3/hogman-hostd" ] || fail "Test 3: standalone hogman-hostd must not be installed"
PATH="$SAFE_PATH" HOME="$H2" sh "$GOOD_INST" --version v0.2.0 --bin-dir "$B3" --no-path >/dev/null
[ "$("$B3/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 3: explicit v0.2.0 hogman --version mismatch"
pass "Test 3: --version v0.2.0-rc.1 (no hogman-PROMOTION) and --version v0.2.0 install single hogman binary"

# Test 4: Bad release Ed25519 signature fails closed.
B4="$TMPDIR_ROOT/bad-relsig-bin"
if PATH="$SAFE_PATH" HOME="$H2" sh "$BAD_RELSIG_INST" --bin-dir "$B4" --no-path >/dev/null 2>&1; then
  fail "Test 4: bad release signature must fail closed"
fi
[ ! -e "$B4/hogman" ] || fail "Test 4: binary must not be installed on bad release sig"
pass "Test 4: bad release Ed25519 signature fails closed"

# Test 5: Release-key-signed hogman-PROMOTION fails closed (R2-C1 key separation).
B5="$TMPDIR_ROOT/relkey-promo-bin"
if PATH="$SAFE_PATH" HOME="$H2" sh "$RELKEY_PROMO_INST" --bin-dir "$B5" --no-path >/dev/null 2>&1; then
  fail "Test 5: release-key-signed hogman-PROMOTION must fail closed (R2-C1)"
fi
[ ! -e "$B5/hogman" ] || fail "Test 5: binary must not be installed when promotion signed by release key"
pass "Test 5: release-key-signed hogman-PROMOTION fails closed (R2-C1)"

# Test 6: hogman-PROMOTION with mismatched sha256sums_sha256 fails closed.
B6="$TMPDIR_ROOT/bad-promosha-bin"
if PATH="$SAFE_PATH" HOME="$H2" sh "$BAD_PROMOSHA_INST" --bin-dir "$B6" --no-path >/dev/null 2>&1; then
  fail "Test 6: mismatched sha256sums_sha256 in hogman-PROMOTION must fail closed"
fi
[ ! -e "$B6/hogman" ] || fail "Test 6: binary must not be installed on promotion sha256 mismatch"
pass "Test 6: mismatched hogman-PROMOTION sha256sums_sha256 fails closed"

# Test 7: Tampered hogman binary SHA-256 fails closed without installing or touching stale hostd.
B7="$TMPDIR_ROOT/bad-binsha-bin"
mkdir -p "$B7"
printf 'keep-existing-hostd\n' > "$B7/hogman-hostd"
if PATH="$SAFE_PATH" HOME="$H2" sh "$BAD_BINSHA_INST" --bin-dir "$B7" --no-path >/dev/null 2>&1; then
  fail "Test 7: tampered hogman binary SHA-256 must fail closed"
fi
[ ! -e "$B7/hogman" ] || fail "Test 7: tampered hogman binary must not install anything"
[ "$(cat "$B7/hogman-hostd")" = "keep-existing-hostd" ] || fail "Test 7: failed SHA-256 verification must not remove existing hogman-hostd"
pass "Test 7: tampered hogman binary SHA-256 fails closed without touching existing state"

# Test 8: Invalid --version tags fail closed (traversal, legacy V1 CalVer, double dot).
B8="$TMPDIR_ROOT/bad-ver-bin"
for bad_ver in "../bad" "v2026.12.14-f943754" "v0.2..0" "0.2.0"; do
  if PATH="$SAFE_PATH" HOME="$H2" sh "$GOOD_INST" --version "$bad_ver" --bin-dir "$B8" --no-path >/dev/null 2>&1; then
    fail "Test 8: invalid --version '$bad_ver' must fail closed"
  fi
done
[ ! -e "$B8/hogman" ] || fail "Test 8: no binary should be installed for invalid --version"
pass "Test 8: invalid --version tags (../bad, v2026.12.14-f943754, v0.2..0, 0.2.0) fail closed"

# Test 9: Symlink --bin-dir, symlink target hogman, symlink stale hogman-hostd, and symlink shell rc protections.
REAL_DIR="$TMPDIR_ROOT/real-dir"
LINK_DIR="$TMPDIR_ROOT/link-dir"
mkdir -p "$REAL_DIR"
ln -s "$REAL_DIR" "$LINK_DIR"
if PATH="$SAFE_PATH" HOME="$H2" sh "$GOOD_INST" --bin-dir "$LINK_DIR" --no-path >/dev/null 2>&1; then
  fail "Test 9: symlink --bin-dir must fail closed"
fi
[ ! -e "$REAL_DIR/hogman" ] || fail "Test 9: symlink --bin-dir wrote through symlink"

B9="$TMPDIR_ROOT/symlink-bin"
DECOY="$TMPDIR_ROOT/decoy-target"
mkdir -p "$B9"
printf 'keep-me\n' > "$DECOY"
ln -s "$DECOY" "$B9/hogman"
if PATH="$SAFE_PATH" HOME="$H2" sh "$GOOD_INST" --bin-dir "$B9" --no-path >/dev/null 2>&1; then
  fail "Test 9: symlink target hogman binary must fail closed"
fi
[ "$(cat "$DECOY")" = "keep-me" ] || fail "Test 9: symlink target hogman binary was clobbered"

B9H="$TMPDIR_ROOT/symlink-hostd-bin"
mkdir -p "$B9H"
ln -s "$DECOY" "$B9H/hogman-hostd"
if PATH="$SAFE_PATH" HOME="$H2" sh "$GOOD_INST" --bin-dir "$B9H" --no-path >/dev/null 2>&1; then
  fail "Test 9: symlink legacy hogman-hostd binary must fail closed"
fi
[ -L "$B9H/hogman-hostd" ] || fail "Test 9: symlink legacy hogman-hostd must not be unlinked"
[ "$(cat "$DECOY")" = "keep-me" ] || fail "Test 9: symlink target hogman-hostd binary was clobbered"
[ ! -e "$B9H/hogman" ] || fail "Test 9: hogman must not install when legacy hogman-hostd is a symlink"

H9="$TMPDIR_ROOT/home9"
RC_DECOY="$TMPDIR_ROOT/rc-decoy"
mkdir -p "$H9"
printf 'rc-keep\n' > "$RC_DECOY"
ln -s "$RC_DECOY" "$H9/.zshrc"
PATH="$SAFE_PATH" HOME="$H9" SHELL="/bin/zsh" sh "$GOOD_INST" >/dev/null
[ -x "$H9/.local/bin/hogman" ] || fail "Test 9: hogman should still install when .zshrc is a symlink"
[ "$(cat "$RC_DECOY")" = "rc-keep" ] || fail "Test 9: symlink .zshrc must never be written through"
pass "Test 9: symlink --bin-dir, symlink hogman/hogman-hostd binaries, and symlink .zshrc protections verified"

# Test 10: On macOS, explicitly exercise the stock LibreSSL -> JXA BigInt RFC 8032 verifier fallback!
if [ "$OS_NAME" = "darwin" ]; then
  STOCK_PATH="/usr/bin:/bin:/usr/sbin:/sbin"
  if /usr/bin/openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    # Even if future macOS adds -rawin to /usr/bin/openssl, test with a no-openssl PATH!
    JXA_BIN_WRAP="$TMPDIR_ROOT/jxa-path"
    mkdir -p "$JXA_BIN_WRAP"
    for cmd in sh awk cat chmod cp curl dd grep id mkdir mktemp mv od printf rm sed stat tail tr uname wc; do
      p="$(PATH="$STOCK_PATH" command -v "$cmd" || true)"
      [ -n "$p" ] && ln -s "$p" "$JXA_BIN_WRAP/$cmd"
    done
    JXA_PATH="$NOOP_SVC_BIN:$JXA_BIN_WRAP"
  else
    JXA_PATH="$NOOP_SVC_BIN:$STOCK_PATH"
  fi

  B10="$TMPDIR_ROOT/jxa-bin"
  PATH="$JXA_PATH" HOME="$H2" sh "$GOOD_INST" --bin-dir "$B10" --no-path >/dev/null \
    || fail "Test 10: macOS JXA BigInt verifier failed on valid domain-separated release+promotion signatures"
  [ "$("$B10/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 10: JXA installed hogman --version mismatch"
  [ ! -e "$B10/hogman-hostd" ] || fail "Test 10: JXA must not install standalone hogman-hostd"

  B10_BAD1="$TMPDIR_ROOT/jxa-bad-relsig"
  if PATH="$JXA_PATH" HOME="$H2" sh "$BAD_RELSIG_INST" --bin-dir "$B10_BAD1" --no-path >/dev/null 2>&1; then
    fail "Test 10: macOS JXA BigInt verifier must reject bad release signature"
  fi
  [ ! -e "$B10_BAD1/hogman" ] || fail "Test 10: JXA bad release sig installed binary"

  B10_BAD2="$TMPDIR_ROOT/jxa-relkey-promo"
  if PATH="$JXA_PATH" HOME="$H2" sh "$RELKEY_PROMO_INST" --bin-dir "$B10_BAD2" --no-path >/dev/null 2>&1; then
    fail "Test 10: macOS JXA BigInt verifier must reject release-key-signed promotion"
  fi
  [ ! -e "$B10_BAD2/hogman" ] || fail "Test 10: JXA release-key-signed promotion installed binary"

  pass "Test 10: macOS stock JXA BigInt RFC 8032 verifier fallback (happy + bad release sig + R2-C1 promo key separation)"
fi

# ---------------------------------------------------------------------------
# Test 11 & Test 12: Exact S6 / #5413 single-binary cutover order & fail-closed
#   Step 1: Stop & unload legacy per-user hogman-hostd service FIRST (binary MUST still exist)
#   Step 2: Delete stale sibling hogman-hostd binary strictly AFTER Step 1 confirmed stopped
#   Step 3: Install new hogman binary & start/restart unified hogman daemon (stale binary & unit GONE)
#   Plus fail-closed test when legacy hostd refuses to stop!
# ---------------------------------------------------------------------------
setup_cutover_stubs() {
  local stub_dir="$1"
  local running_flag="$2"
  local refuse_stop="$3"
  local expect_bin="$4"
  local event_log="$5"
  local daemon_running_flag="${6:-}"
  mkdir -p "$stub_dir"

  cat > "$stub_dir/launchctl" <<EOF
#!/bin/sh
sub="\${1:-}"
target="\${2:-}"
case "\$sub" in
  print)
    case "\$target" in
      */network.hogman.hostd)
        if [ -f "$running_flag" ]; then
          printf 'state = running\npid = 4242\n'
          exit 0
        fi
        echo "Could not find service" >&2
        exit 113
        ;;
      */network.hogman.daemon)
        if [ -n "$daemon_running_flag" ] && [ -f "$daemon_running_flag" ]; then
          printf 'state = running\npid = 5151\n'
          exit 0
        fi
        echo "Could not find service" >&2
        exit 113
        ;;
    esac
    exit 113
    ;;
  bootout)
    if [ ! -f "$expect_bin" ]; then
      printf 'ORDER_VIOLATION:hostd_bin_deleted_before_bootout\n' >> "$event_log"
      exit 90
    fi
    printf 'STEP1_STOP_UNLOAD_HOSTD\n' >> "$event_log"
    if [ "$refuse_stop" = "1" ]; then
      echo "Boot-out failed: 5: Input/output error" >&2
      exit 5
    fi
    rm -f "$running_flag"
    exit 0
    ;;
esac
exit 0
EOF
  chmod 0755 "$stub_dir/launchctl"

  cat > "$stub_dir/systemctl" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--user" ]; then
  shift
fi
sub="\${1:-}"
case "\$sub" in
  show-environment)
    echo "PATH=\$PATH"
    exit 0
    ;;
  show)
    unit=""
    for arg in "\$@"; do unit="\$arg"; done
    if [ "\$unit" = "hogman-hostd.service" ]; then
      if [ -f "$running_flag" ]; then
        echo "active"
      else
        echo "inactive"
      fi
      exit 0
    fi
    if [ "\$unit" = "hogman-daemon.service" ]; then
      if [ -n "$daemon_running_flag" ] && [ -f "$daemon_running_flag" ]; then
        echo "active"
      else
        echo "inactive"
      fi
      exit 0
    fi
    echo "inactive"
    exit 0
    ;;
  disable)
    if [ ! -f "$expect_bin" ]; then
      printf 'ORDER_VIOLATION:hostd_bin_deleted_before_disable_now\n' >> "$event_log"
      exit 90
    fi
    printf 'STEP1_STOP_UNLOAD_HOSTD\n' >> "$event_log"
    if [ "$refuse_stop" = "1" ]; then
      echo "Failed to stop hogman-hostd.service" >&2
      exit 1
    fi
    rm -f "$running_flag"
    exit 0
    ;;
  daemon-reload)
    printf 'STEP1_DAEMON_RELOAD\n' >> "$event_log"
    exit 0
    ;;
esac
exit 0
EOF
  chmod 0755 "$stub_dir/systemctl"
}

# Test 11: Exact #5413 cutover order (legacy hostd running, daemon not installed yet -> service install).
H11="$TMPDIR_ROOT/home11"
B11="$TMPDIR_ROOT/cutover-bin"
S11="$TMPDIR_ROOT/cutover-stubs"
FLAG11="$TMPDIR_ROOT/t11-hostd.running"
LOG11="$TMPDIR_ROOT/t11-order.log"
mkdir -p "$H11" "$B11"
: > "$FLAG11"
: > "$LOG11"
make_fake_bin "$B11/hogman" "hogman 0.1.9"
make_fake_bin "$B11/hogman-hostd" "hogman-hostd 0.1.9"

if [ "$OS_NAME" = "darwin" ]; then
  mkdir -p "$H11/Library/LaunchAgents"
  LEGACY_UNIT11="$H11/Library/LaunchAgents/network.hogman.hostd.plist"
  printf '<plist/>\n' > "$LEGACY_UNIT11"
else
  mkdir -p "$H11/.config/systemd/user/default.target.wants"
  LEGACY_UNIT11="$H11/.config/systemd/user/hogman-hostd.service"
  LEGACY_WANTS11="$H11/.config/systemd/user/default.target.wants/hogman-hostd.service"
  printf '[Unit]\nDescription=legacy\n' > "$LEGACY_UNIT11"
  ln -s "$LEGACY_UNIT11" "$LEGACY_WANTS11"
fi

setup_cutover_stubs "$S11" "$FLAG11" "0" "$B11/hogman-hostd" "$LOG11"
PATH="$S11:$PATH" HOME="$H11" \
  CUTOVER_EVENT_LOG="$LOG11" \
  CUTOVER_EXPECT_ABSENT_BIN="$B11/hogman-hostd" \
  CUTOVER_EXPECT_ABSENT_UNIT="$LEGACY_UNIT11" \
  sh "$CUTOVER_INST" --bin-dir "$B11" --no-path >/dev/null \
  || fail "Test 11: single-binary cutover install failed"

[ -x "$B11/hogman" ] || fail "Test 11: new hogman binary not installed"
[ "$("$B11/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 11: hogman was not upgraded"
[ ! -e "$B11/hogman-hostd" ] || fail "Test 11: stale sibling hogman-hostd binary was not removed"
[ ! -e "$LEGACY_UNIT11" ] || fail "Test 11: legacy per-user hostd unit/plist was not removed"
if [ "$OS_NAME" = "linux" ] && [ -L "$LEGACY_WANTS11" ]; then
  fail "Test 11: legacy systemd wants symlink was not removed"
fi
if grep -Fq "ORDER_VIOLATION" "$LOG11"; then
  fail "Test 11: #5413 cutover ordering violated: $(cat "$LOG11")"
fi
step1_line="$(grep -n '^STEP1_STOP_UNLOAD_HOSTD$' "$LOG11" | head -n 1 | cut -d: -f1)"
step3_line="$(grep -n '^STEP3_SERVICE_install$' "$LOG11" | head -n 1 | cut -d: -f1)"
[ -n "$step1_line" ] && [ -n "$step3_line" ] && [ "$step1_line" -lt "$step3_line" ] \
  || fail "Test 11: expected STEP1_STOP_UNLOAD_HOSTD before STEP3_SERVICE_install, log was:\n$(cat "$LOG11")"

# Subcase 11b: HOGMAN_NO_SERVICE=1 retires legacy hostd + removes stale binary, skips daemon start.
H11B="$TMPDIR_ROOT/home11b"
B11B="$TMPDIR_ROOT/cutover-nosvc-bin"
S11B="$TMPDIR_ROOT/cutover-nosvc-stubs"
FLAG11B="$TMPDIR_ROOT/t11b-hostd.running"
LOG11B="$TMPDIR_ROOT/t11b-order.log"
mkdir -p "$H11B" "$B11B"
: > "$FLAG11B"
: > "$LOG11B"
make_fake_bin "$B11B/hogman-hostd" "hogman-hostd 0.1.9"
if [ "$OS_NAME" = "darwin" ]; then
  mkdir -p "$H11B/Library/LaunchAgents"
  LEGACY_UNIT11B="$H11B/Library/LaunchAgents/network.hogman.hostd.plist"
  printf '<plist/>\n' > "$LEGACY_UNIT11B"
else
  mkdir -p "$H11B/.config/systemd/user"
  LEGACY_UNIT11B="$H11B/.config/systemd/user/hogman-hostd.service"
  printf '[Unit]\nDescription=legacy\n' > "$LEGACY_UNIT11B"
fi
setup_cutover_stubs "$S11B" "$FLAG11B" "0" "$B11B/hogman-hostd" "$LOG11B"
PATH="$S11B:$PATH" HOME="$H11B" HOGMAN_NO_SERVICE=1 \
  CUTOVER_EVENT_LOG="$LOG11B" \
  CUTOVER_EXPECT_ABSENT_BIN="$B11B/hogman-hostd" \
  CUTOVER_EXPECT_ABSENT_UNIT="$LEGACY_UNIT11B" \
  sh "$CUTOVER_INST" --bin-dir "$B11B" --no-path >/dev/null \
  || fail "Test 11b: HOGMAN_NO_SERVICE=1 cutover failed"
[ ! -e "$B11B/hogman-hostd" ] || fail "Test 11b: stale sibling hogman-hostd must still be removed"
[ ! -e "$LEGACY_UNIT11B" ] || fail "Test 11b: legacy unit must still be retired"
if grep -Fq "STEP3_SERVICE_" "$LOG11B"; then
  fail "Test 11b: HOGMAN_NO_SERVICE=1 must skip starting unified daemon: $(cat "$LOG11B")"
fi

# Subcase 11c: Already-running unified daemon with no legacy hostd -> invokes `hogman service restart`.
H11C="$TMPDIR_ROOT/home11c"
B11C="$TMPDIR_ROOT/cutover-restart-bin"
S11C="$TMPDIR_ROOT/cutover-restart-stubs"
FLAG11C_H="$TMPDIR_ROOT/t11c-hostd.absent"
FLAG11C_D="$TMPDIR_ROOT/t11c-daemon.running"
LOG11C="$TMPDIR_ROOT/t11c-order.log"
mkdir -p "$H11C" "$B11C"
: > "$FLAG11C_D"
: > "$LOG11C"
if [ "$OS_NAME" = "darwin" ]; then
  mkdir -p "$H11C/Library/LaunchAgents"
  printf '<plist/>\n' > "$H11C/Library/LaunchAgents/network.hogman.daemon.plist"
else
  mkdir -p "$H11C/.config/systemd/user"
  printf '[Unit]\nDescription=daemon\n' > "$H11C/.config/systemd/user/hogman-daemon.service"
fi
setup_cutover_stubs "$S11C" "$FLAG11C_H" "0" "$B11C/hogman-hostd" "$LOG11C" "$FLAG11C_D"
PATH="$S11C:$PATH" HOME="$H11C" \
  CUTOVER_EVENT_LOG="$LOG11C" \
  sh "$CUTOVER_INST" --bin-dir "$B11C" --no-path >/dev/null \
  || fail "Test 11c: running-daemon restart cutover failed"
grep -Fxq "STEP3_SERVICE_restart" "$LOG11C" \
  || fail "Test 11c: expected STEP3_SERVICE_restart for running unified daemon, log was: $(cat "$LOG11C")"
pass "Test 11: exact #5413 cutover order (stop+unload legacy hostd -> delete stale binary -> install/start/restart unified daemon) + HOGMAN_NO_SERVICE=1 verified"

# Test 12: Fail-closed when legacy per-user hogman-hostd refuses to stop!
H12="$TMPDIR_ROOT/home12"
B12="$TMPDIR_ROOT/cutover-fail-bin"
S12="$TMPDIR_ROOT/cutover-fail-stubs"
FLAG12="$TMPDIR_ROOT/t12-hostd.running"
LOG12="$TMPDIR_ROOT/t12-order.log"
mkdir -p "$H12" "$B12"
: > "$FLAG12"
: > "$LOG12"
make_fake_bin "$B12/hogman" "hogman 0.1.9"
make_fake_bin "$B12/hogman-hostd" "hogman-hostd 0.1.9"
if [ "$OS_NAME" = "darwin" ]; then
  mkdir -p "$H12/Library/LaunchAgents"
  LEGACY_UNIT12="$H12/Library/LaunchAgents/network.hogman.hostd.plist"
  printf '<plist/>\n' > "$LEGACY_UNIT12"
else
  mkdir -p "$H12/.config/systemd/user"
  LEGACY_UNIT12="$H12/.config/systemd/user/hogman-hostd.service"
  printf '[Unit]\nDescription=legacy\n' > "$LEGACY_UNIT12"
fi

setup_cutover_stubs "$S12" "$FLAG12" "1" "$B12/hogman-hostd" "$LOG12"
if PATH="$S12:$PATH" HOME="$H12" \
  CUTOVER_EVENT_LOG="$LOG12" \
  CUTOVER_EXPECT_ABSENT_BIN="$B12/hogman-hostd" \
  CUTOVER_EXPECT_ABSENT_UNIT="$LEGACY_UNIT12" \
  sh "$CUTOVER_INST" --bin-dir "$B12" --no-path >/dev/null 2>&1; then
  fail "Test 12: installer MUST fail closed when legacy per-user hogman-hostd refuses to stop"
fi

[ -f "$B12/hogman-hostd" ] || fail "Test 12: stale hogman-hostd binary MUST NOT be deleted when legacy hostd refused to stop"
[ "$("$B12/hogman" --version)" = "hogman 0.1.9" ] || fail "Test 12: existing hogman binary must remain unchanged when cutover fails closed"
[ -f "$LEGACY_UNIT12" ] || fail "Test 12: legacy unit/plist must not be removed while process is still running"
if grep -Fq "STEP3_SERVICE_" "$LOG12"; then
  fail "Test 12: unified daemon MUST NOT be started when legacy hostd refused to stop: $(cat "$LOG12")"
fi
pass "Test 12: fail-closed when legacy per-user hogman-hostd refuses to stop (binary/unit intact, daemon never started)"

# Test 13: Linux with no systemd --user bus MUST verify via pgrep before removing legacy unit!
# Runs on both Linux and macOS using a Linux-emulated release tree and stubbed uname/systemctl/pgrep.
ORIG_CLI_ASSET="$CLI_ASSET"
CLI_ASSET="hogman-linux-${ARCH_NAME}"
build_case_tree "linux-nobus" "v0.2.0" "20" "1" "cutover"
printf '%s\n' "v0.2.0" > "$WWW/linux-nobus/releases/latest-tag"
CLI_ASSET="$ORIG_CLI_ASSET"
LINUX_NOBUS_INST="$TMPDIR_ROOT/install-linux-nobus.sh"
make_patched_installer "linux-nobus" "$LINUX_NOBUS_INST"

setup_linux_nobus_stubs() {
  local stub_dir="$1"
  local pgrep_exit="$2"
  mkdir -p "$stub_dir"
  cat > "$stub_dir/uname" <<EOF
#!/bin/sh
if [ "\${1:-}" = "-s" ]; then
  printf 'Linux\n'
  exit 0
fi
if [ "\${1:-}" = "-m" ]; then
  printf '%s\n' "$(uname -m)"
  exit 0
fi
exec /usr/bin/uname "\$@"
EOF
  chmod 0755 "$stub_dir/uname"
  if [ "$OS_NAME" = "darwin" ]; then
    cat > "$stub_dir/stat" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-c" ] && [ "${2:-}" = "%u" ]; then
  exec /usr/bin/stat -f '%u' "$3"
fi
exec /usr/bin/stat "$@"
EOF
    chmod 0755 "$stub_dir/stat"
  fi
  cat > "$stub_dir/systemctl" <<'EOF'
#!/bin/sh
# Simulate no systemd --user bus available.
exit 1
EOF
  chmod 0755 "$stub_dir/systemctl"
  cat > "$stub_dir/pgrep" <<EOF
#!/bin/sh
exit $pgrep_exit
EOF
  chmod 0755 "$stub_dir/pgrep"
}

# 13a: pgrep reports same-UID hogman-hostd is running -> MUST fail closed (preserve unit & binary)!
H13A="$TMPDIR_ROOT/home13a"
B13A="$TMPDIR_ROOT/bin13a"
S13A="$TMPDIR_ROOT/stubs13a"
mkdir -p "$H13A/.config/systemd/user" "$B13A"
UNIT13A="$H13A/.config/systemd/user/hogman-hostd.service"
printf '[Unit]\nDescription=legacy\n' > "$UNIT13A"
make_fake_bin "$B13A/hogman" "hogman 0.1.9"
make_fake_bin "$B13A/hogman-hostd" "hogman-hostd 0.1.9"
setup_linux_nobus_stubs "$S13A" "0"
if PATH="$S13A:$PATH" HOME="$H13A" sh "$LINUX_NOBUS_INST" --bin-dir "$B13A" --no-path >/dev/null 2>&1; then
  fail "Test 13a: Linux no-user-bus installer MUST fail closed when pgrep finds live hogman-hostd"
fi
[ -f "$UNIT13A" ] || fail "Test 13a: legacy unit must be preserved when hogman-hostd is still running"
[ -f "$B13A/hogman-hostd" ] || fail "Test 13a: stale hogman-hostd binary must be preserved when still running"
[ "$("$B13A/hogman" --version)" = "hogman 0.1.9" ] || fail "Test 13a: existing hogman binary must stay unchanged"

# 13b: pgrep confirms no same-UID hogman-hostd running (exit 1) -> cleans up unit + stale binary + installs!
H13B="$TMPDIR_ROOT/home13b"
B13B="$TMPDIR_ROOT/bin13b"
S13B="$TMPDIR_ROOT/stubs13b"
mkdir -p "$H13B/.config/systemd/user" "$B13B"
UNIT13B="$H13B/.config/systemd/user/hogman-hostd.service"
printf '[Unit]\nDescription=legacy\n' > "$UNIT13B"
make_fake_bin "$B13B/hogman" "hogman 0.1.9"
make_fake_bin "$B13B/hogman-hostd" "hogman-hostd 0.1.9"
setup_linux_nobus_stubs "$S13B" "1"
PATH="$S13B:$PATH" HOME="$H13B" sh "$LINUX_NOBUS_INST" --bin-dir "$B13B" --no-path >/dev/null \
  || fail "Test 13b: Linux no-user-bus installer should succeed once pgrep confirms hogman-hostd stopped"
[ ! -e "$UNIT13B" ] || fail "Test 13b: legacy unit should be removed after pgrep confirms stopped"
[ ! -e "$B13B/hogman-hostd" ] || fail "Test 13b: stale hogman-hostd binary should be removed"
[ "$("$B13B/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 13b: new hogman binary not installed"
pass "Test 13: Linux no-user-bus installer checks pgrep before removing legacy unit (fail-closed when live, cleans up when stopped)"

# Test 14: Low-speed stalled download (~256 B/s on attempt 1) aborts cleanly and retries on a
# fresh connection (attempt 2 succeeds with verified SHA-256).
H14="$TMPDIR_ROOT/home14"
B14="$TMPDIR_ROOT/stall-bin"
mkdir -p "$H14"
stall_err="$(PATH="$SAFE_PATH" HOME="$H14" sh "$STALL_INST" --bin-dir "$B14" --no-path 2>&1 >/dev/null)" \
  || fail "Test 14: installer failed to recover from stalled download on attempt 1: $stall_err"
printf '%s\n' "$stall_err" | grep -Fq "download stalled or interrupted (attempt 1/3); retrying with a fresh connection..." \
  || fail "Test 14: expected retry notice on stderr, got: $stall_err"
[ -x "$B14/hogman" ] || fail "Test 14: hogman binary not installed after retry"
[ "$("$B14/hogman" --version)" = "hogman 0.2.0" ] || fail "Test 14: hogman --version mismatch after retry"
pass "Test 14: low-speed stalled download aborts and retries on a fresh connection with SHA-256 verification"

# Test 15: macOS async launchctl bootout drain wait + retried-install daemon startup recovery (#5491/#5493).
if [ "$OS_NAME" = "darwin" ]; then
  # 15a: launchctl print reports running for 2 post-bootout polls, then exits 113 on poll 3 -> succeeds!
  H15A="$TMPDIR_ROOT/home15a"
  B15A="$TMPDIR_ROOT/async-drain-bin"
  S15A="$TMPDIR_ROOT/async-drain-stubs"
  CNT15A="$TMPDIR_ROOT/t15a-polls"
  LOG15A="$TMPDIR_ROOT/t15a-order.log"
  mkdir -p "$H15A/Library/LaunchAgents" "$B15A" "$S15A"
  printf '0\n' > "$CNT15A"
  : > "$LOG15A"
  UNIT15A="$H15A/Library/LaunchAgents/network.hogman.hostd.plist"
  printf '<plist/>\n' > "$UNIT15A"
  make_fake_bin "$B15A/hogman" "hogman 0.1.9"
  make_fake_bin "$B15A/hogman-hostd" "hogman-hostd 0.1.9"
  cat > "$S15A/launchctl" <<EOF
#!/bin/sh
sub="\${1:-}"
target="\${2:-}"
case "\$sub" in
  print)
    case "\$target" in
      */network.hogman.hostd)
        c="\$(cat "$CNT15A")"
        if [ "\$c" -lt 3 ]; then
          printf '%s\n' "\$((c + 1))" > "$CNT15A"
          printf 'state = running\npid = 4242\n'
          exit 0
        fi
        echo "Could not find service" >&2
        exit 113
        ;;
    esac
    exit 113
    ;;
  bootout)
    # Simulate async launchd return: bootout succeeds immediately while hostd takes 2 polls to exit.
    printf 'STEP1_ASYNC_BOOTOUT\n' >> "$LOG15A"
    exit 0
    ;;
esac
exit 0
EOF
  chmod 0755 "$S15A/launchctl"
  PATH="$S15A:$PATH" HOME="$H15A" \
    CUTOVER_EVENT_LOG="$LOG15A" \
    CUTOVER_EXPECT_ABSENT_BIN="$B15A/hogman-hostd" \
    CUTOVER_EXPECT_ABSENT_UNIT="$UNIT15A" \
    sh "$CUTOVER_INST" --bin-dir "$B15A" --no-path >/dev/null \
    || fail "Test 15a: installer must wait for async launchctl bootout drain instead of failing prematurely"
  [ ! -e "$UNIT15A" ] || fail "Test 15a: legacy plist not removed after async drain"
  [ ! -e "$B15A/hogman-hostd" ] || fail "Test 15a: stale hogman-hostd not removed after async drain"
  grep -Fxq "STEP3_SERVICE_install" "$LOG15A" \
    || fail "Test 15a: unified daemon was not started after async bootout drain: $(cat "$LOG15A")"

  # 15b: Retried install where legacy plist existed (hostd already stopped) still starts unified daemon!
  H15B="$TMPDIR_ROOT/home15b"
  B15B="$TMPDIR_ROOT/retry-install-bin"
  LOG15B="$TMPDIR_ROOT/t15b-order.log"
  mkdir -p "$H15B/Library/LaunchAgents" "$B15B"
  : > "$LOG15B"
  UNIT15B="$H15B/Library/LaunchAgents/network.hogman.hostd.plist"
  printf '<plist/>\n' > "$UNIT15B"
  PATH="$NOOP_SVC_BIN:$PATH" HOME="$H15B" \
    CUTOVER_EVENT_LOG="$LOG15B" \
    CUTOVER_EXPECT_ABSENT_UNIT="$UNIT15B" \
    sh "$CUTOVER_INST" --bin-dir "$B15B" --no-path >/dev/null \
    || fail "Test 15b: retried install with stopped legacy plist failed"
  [ ! -e "$UNIT15B" ] || fail "Test 15b: legacy plist not removed on retried install"
  grep -Fxq "STEP3_SERVICE_install" "$LOG15B" \
    || fail "Test 15b: retried install must start unified daemon when legacy plist existed: $(cat "$LOG15B")"
  pass "Test 15: macOS async launchctl bootout drain wait and retried-install daemon startup verified"
fi

# ---------------------------------------------------------------------------
# Test 16: macOS bash login-shell (~/.bash_profile) vs Linux bash (~/.bashrc) PATH updates
#   Runs on both macOS and Linux using emulated uname stubs for the opposite OS.
# ---------------------------------------------------------------------------
REAL_UNAME="$(command -v uname)"
EXPECTED_PATH_LINE='export PATH="$HOME/.local/bin:$PATH"'

make_os_uname_stub() {
  local stub_dir="$1"
  local fake_uname_s="$2"
  mkdir -p "$stub_dir"
  cat > "$stub_dir/uname" <<EOF
#!/bin/sh
if [ "\${1:-}" = "-s" ]; then
  printf '%s\n' "$fake_uname_s"
  exit 0
fi
if [ "\${1:-}" = "-m" ]; then
  printf '%s\n' "$(uname -m)"
  exit 0
fi
exec "$REAL_UNAME" "\$@"
EOF
  chmod 0755 "$stub_dir/uname"
}

if [ "$OS_NAME" = "darwin" ]; then
  DARWIN_RC_INST="$GOOD_INST"
  DARWIN_RC_PATH="$SAFE_PATH"

  ORIG_CLI_ASSET="$CLI_ASSET"
  CLI_ASSET="hogman-linux-${ARCH_NAME}"
  build_case_tree "linux-rc" "v0.2.0" "100" "1"
  CLI_ASSET="$ORIG_CLI_ASSET"
  LINUX_RC_INST="$TMPDIR_ROOT/install-linux-rc.sh"
  make_patched_installer "linux-rc" "$LINUX_RC_INST"
  STUB_LINUX_RC="$TMPDIR_ROOT/stub-linux-rc"
  make_os_uname_stub "$STUB_LINUX_RC" "Linux"
  LINUX_RC_PATH="$STUB_LINUX_RC:$SAFE_PATH"
else
  LINUX_RC_INST="$GOOD_INST"
  LINUX_RC_PATH="$SAFE_PATH"

  ORIG_CLI_ASSET="$CLI_ASSET"
  CLI_ASSET="hogman-darwin-${ARCH_NAME}"
  build_case_tree "darwin-rc" "v0.2.0" "100" "1"
  CLI_ASSET="$ORIG_CLI_ASSET"
  DARWIN_RC_INST="$TMPDIR_ROOT/install-darwin-rc.sh"
  make_patched_installer "darwin-rc" "$DARWIN_RC_INST"
  STUB_DARWIN_RC="$TMPDIR_ROOT/stub-darwin-rc"
  make_os_uname_stub "$STUB_DARWIN_RC" "Darwin"
  DARWIN_RC_PATH="$STUB_DARWIN_RC:$SAFE_PATH"
fi

# 16a: darwin + SHELL=/bin/bash with no ~/.bashrc -> writes ~/.bash_profile only,
#      prints `source ~/.bash_profile`, and is idempotent on rerun.
H16A="$TMPDIR_ROOT/home16a"
mkdir -p "$H16A"
out16a="$(PATH="$DARWIN_RC_PATH" HOME="$H16A" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16a: darwin bash install (no .bashrc) failed"
[ -f "$H16A/.bash_profile" ] || fail "Test 16a: ~/.bash_profile was not created"
[ ! -e "$H16A/.bashrc" ] && [ ! -L "$H16A/.bashrc" ] || fail "Test 16a: must not create a stray ~/.bashrc"
cnt16a="$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16A/.bash_profile")"
[ "$cnt16a" = "1" ] || fail "Test 16a: expected 1 PATH line in ~/.bash_profile, got $cnt16a"
printf '%s\n' "$out16a" | grep -Fq "source ~/.bash_profile" \
  || fail "Test 16a: expected 'source ~/.bash_profile' reload hint in output: $out16a"
printf '%s\n' "$out16a" | grep -Fxq "  Create a new pen:             hogman init" \
  || fail "Test 16a: expected 'hogman init' next step in output: $out16a"

out16a_rerun="$(PATH="$DARWIN_RC_PATH" HOME="$H16A" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16a: darwin bash rerun failed"
cnt16a_rerun="$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16A/.bash_profile")"
[ "$cnt16a_rerun" = "1" ] || fail "Test 16a: ~/.bash_profile PATH line duplicated on rerun ($cnt16a_rerun)"
[ ! -e "$H16A/.bashrc" ] && [ ! -L "$H16A/.bashrc" ] || fail "Test 16a: rerun must not create ~/.bashrc"
printf '%s\n' "$out16a_rerun" | grep -Fq "source ~/.bash_profile" \
  || fail "Test 16a: expected 'source ~/.bash_profile' reload hint on rerun: $out16a_rerun"

# 16b: darwin + SHELL=/bin/bash with existing regular ~/.bashrc -> updates BOTH
#      ~/.bash_profile and ~/.bashrc idempotently.
H16B="$TMPDIR_ROOT/home16b"
mkdir -p "$H16B"
printf '# existing bashrc\n' > "$H16B/.bashrc"
out16b="$(PATH="$DARWIN_RC_PATH" HOME="$H16B" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16b: darwin bash install (with existing .bashrc) failed"
[ -f "$H16B/.bash_profile" ] || fail "Test 16b: ~/.bash_profile was not created"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16B/.bash_profile")" = "1" ] \
  || fail "Test 16b: expected 1 PATH line in ~/.bash_profile"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16B/.bashrc")" = "1" ] \
  || fail "Test 16b: expected 1 PATH line in existing ~/.bashrc"
grep -Fxq '# existing bashrc' "$H16B/.bashrc" \
  || fail "Test 16b: existing ~/.bashrc content was not preserved"
printf '%s\n' "$out16b" | grep -Fq "source ~/.bash_profile" \
  || fail "Test 16b: expected 'source ~/.bash_profile' reload hint in output: $out16b"

PATH="$DARWIN_RC_PATH" HOME="$H16B" SHELL="/bin/bash" sh "$DARWIN_RC_INST" >/dev/null \
  || fail "Test 16b: darwin bash rerun (with existing .bashrc) failed"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16B/.bash_profile")" = "1" ] \
  || fail "Test 16b: ~/.bash_profile PATH line duplicated on rerun"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16B/.bashrc")" = "1" ] \
  || fail "Test 16b: ~/.bashrc PATH line duplicated on rerun"

# 16c: darwin + SHELL=/bin/bash symlink protections (fail-closed: never write through symlinks).
H16C="$TMPDIR_ROOT/home16c"
BP_DECOY="$TMPDIR_ROOT/bp-decoy"
BRC_DECOY="$TMPDIR_ROOT/brc-decoy"
mkdir -p "$H16C"
printf 'bp-keep\n' > "$BP_DECOY"
printf 'brc-keep\n' > "$BRC_DECOY"
ln -s "$BP_DECOY" "$H16C/.bash_profile"
ln -s "$BRC_DECOY" "$H16C/.bashrc"
out16c="$(PATH="$DARWIN_RC_PATH" HOME="$H16C" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16c: darwin bash install should still install binary when rc files are symlinks"
[ -x "$H16C/.local/bin/hogman" ] || fail "Test 16c: hogman binary not installed"
[ "$(cat "$BP_DECOY")" = "bp-keep" ] || fail "Test 16c: symlink ~/.bash_profile was written through"
[ "$(cat "$BRC_DECOY")" = "brc-keep" ] || fail "Test 16c: symlink ~/.bashrc was written through"
printf '%s\n' "$out16c" | grep -Fq "Skipped updating $H16C/.bash_profile" \
  || fail "Test 16c: missing skip notice for symlink ~/.bash_profile: $out16c"
printf '%s\n' "$out16c" | grep -Fq "Skipped updating $H16C/.bashrc" \
  || fail "Test 16c: missing skip notice for symlink ~/.bashrc: $out16c"
if printf '%s\n' "$out16c" | grep -Fq "source ~/.bash_profile"; then
  fail "Test 16c: must not print 'source ~/.bash_profile' when ~/.bash_profile was skipped: $out16c"
fi

H16C2="$TMPDIR_ROOT/home16c2"
BRC_DECOY2="$TMPDIR_ROOT/brc-decoy2"
mkdir -p "$H16C2"
printf 'brc2-keep\n' > "$BRC_DECOY2"
ln -s "$BRC_DECOY2" "$H16C2/.bashrc"
out16c2="$(PATH="$DARWIN_RC_PATH" HOME="$H16C2" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16c2: darwin bash install with symlink ~/.bashrc failed"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16C2/.bash_profile")" = "1" ] \
  || fail "Test 16c2: ~/.bash_profile should still be updated when only ~/.bashrc is a symlink"
[ "$(cat "$BRC_DECOY2")" = "brc2-keep" ] || fail "Test 16c2: symlink ~/.bashrc was written through"
printf '%s\n' "$out16c2" | grep -Fq "Skipped updating $H16C2/.bashrc" \
  || fail "Test 16c2: missing skip notice for symlink ~/.bashrc: $out16c2"
printf '%s\n' "$out16c2" | grep -Fq "source ~/.bash_profile" \
  || fail "Test 16c2: expected 'source ~/.bash_profile' when ~/.bash_profile succeeded: $out16c2"

# 16d: linux + SHELL=/bin/bash continues updating ~/.bashrc only (not ~/.bash_profile).
H16D="$TMPDIR_ROOT/home16d"
mkdir -p "$H16D"
out16d="$(PATH="$LINUX_RC_PATH" HOME="$H16D" SHELL="/bin/bash" sh "$LINUX_RC_INST")" \
  || fail "Test 16d: linux bash install failed"
[ -f "$H16D/.bashrc" ] || fail "Test 16d: ~/.bashrc was not created on Linux"
[ ! -e "$H16D/.bash_profile" ] && [ ! -L "$H16D/.bash_profile" ] \
  || fail "Test 16d: Linux bash install must not create ~/.bash_profile"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16D/.bashrc")" = "1" ] \
  || fail "Test 16d: expected 1 PATH line in ~/.bashrc on Linux"
if printf '%s\n' "$out16d" | grep -Fq "source ~/.bash_profile"; then
  fail "Test 16d: Linux bash install must not print 'source ~/.bash_profile': $out16d"
fi
PATH="$LINUX_RC_PATH" HOME="$H16D" SHELL="/bin/bash" sh "$LINUX_RC_INST" >/dev/null \
  || fail "Test 16d: linux bash rerun failed"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16D/.bashrc")" = "1" ] \
  || fail "Test 16d: ~/.bashrc PATH line duplicated on Linux rerun"
[ ! -e "$H16D/.bash_profile" ] && [ ! -L "$H16D/.bash_profile" ] \
  || fail "Test 16d: Linux bash rerun must not create ~/.bash_profile"

# 16e: darwin + SHELL=/bin/bash with only ~/.profile existing -> appends to ~/.profile
#      (must NOT shadow it by creating ~/.bash_profile), prints `source ~/.profile`, idempotent.
H16E="$TMPDIR_ROOT/home16e"
mkdir -p "$H16E"
printf '# existing profile\n' > "$H16E/.profile"
out16e="$(PATH="$DARWIN_RC_PATH" HOME="$H16E" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16e: darwin bash install (with existing .profile) failed"
[ ! -e "$H16E/.bash_profile" ] && [ ! -L "$H16E/.bash_profile" ] \
  || fail "Test 16e: must not create ~/.bash_profile when ~/.profile already exists"
[ ! -e "$H16E/.bash_login" ] && [ ! -L "$H16E/.bash_login" ] \
  || fail "Test 16e: must not create ~/.bash_login"
[ ! -e "$H16E/.bashrc" ] && [ ! -L "$H16E/.bashrc" ] \
  || fail "Test 16e: must not create a stray ~/.bashrc"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16E/.profile")" = "1" ] \
  || fail "Test 16e: expected 1 PATH line in ~/.profile"
grep -Fxq '# existing profile' "$H16E/.profile" \
  || fail "Test 16e: existing ~/.profile content was not preserved"
printf '%s\n' "$out16e" | grep -Fq "source ~/.profile" \
  || fail "Test 16e: expected 'source ~/.profile' reload hint in output: $out16e"
if printf '%s\n' "$out16e" | grep -Fq "source ~/.bash_profile"; then
  fail "Test 16e: must not print 'source ~/.bash_profile' when updating ~/.profile: $out16e"
fi
out16e_rerun="$(PATH="$DARWIN_RC_PATH" HOME="$H16E" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16e: darwin bash rerun (with existing .profile) failed"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16E/.profile")" = "1" ] \
  || fail "Test 16e: ~/.profile PATH line duplicated on rerun"
[ ! -e "$H16E/.bash_profile" ] && [ ! -L "$H16E/.bash_profile" ] \
  || fail "Test 16e: rerun must not create ~/.bash_profile"
printf '%s\n' "$out16e_rerun" | grep -Fq "source ~/.profile" \
  || fail "Test 16e: expected 'source ~/.profile' reload hint on rerun: $out16e_rerun"

# 16f: darwin + SHELL=/bin/bash with only ~/.bash_login existing -> appends to ~/.bash_login
#      (must NOT shadow it by creating ~/.bash_profile), prints `source ~/.bash_login`, idempotent.
H16F="$TMPDIR_ROOT/home16f"
mkdir -p "$H16F"
printf '# existing bash_login\n' > "$H16F/.bash_login"
out16f="$(PATH="$DARWIN_RC_PATH" HOME="$H16F" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16f: darwin bash install (with existing .bash_login) failed"
[ ! -e "$H16F/.bash_profile" ] && [ ! -L "$H16F/.bash_profile" ] \
  || fail "Test 16f: must not create ~/.bash_profile when ~/.bash_login already exists"
[ ! -e "$H16F/.bashrc" ] && [ ! -L "$H16F/.bashrc" ] \
  || fail "Test 16f: must not create a stray ~/.bashrc"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16F/.bash_login")" = "1" ] \
  || fail "Test 16f: expected 1 PATH line in ~/.bash_login"
grep -Fxq '# existing bash_login' "$H16F/.bash_login" \
  || fail "Test 16f: existing ~/.bash_login content was not preserved"
printf '%s\n' "$out16f" | grep -Fq "source ~/.bash_login" \
  || fail "Test 16f: expected 'source ~/.bash_login' reload hint in output: $out16f"
if printf '%s\n' "$out16f" | grep -Fq "source ~/.bash_profile"; then
  fail "Test 16f: must not print 'source ~/.bash_profile' when updating ~/.bash_login: $out16f"
fi
out16f_rerun="$(PATH="$DARWIN_RC_PATH" HOME="$H16F" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16f: darwin bash rerun (with existing .bash_login) failed"
[ "$(grep -Fxc "$EXPECTED_PATH_LINE" "$H16F/.bash_login")" = "1" ] \
  || fail "Test 16f: ~/.bash_login PATH line duplicated on rerun"
[ ! -e "$H16F/.bash_profile" ] && [ ! -L "$H16F/.bash_profile" ] \
  || fail "Test 16f: rerun must not create ~/.bash_profile"
printf '%s\n' "$out16f_rerun" | grep -Fq "source ~/.bash_login" \
  || fail "Test 16f: expected 'source ~/.bash_login' reload hint on rerun: $out16f_rerun"

# 16g: darwin + SHELL=/bin/bash with symlinked ~/.bash_profile AND regular ~/.profile ->
#      skips ~/.bash_profile fail-closed, does NOT fall through to ~/.profile, prints manual export.
H16G="$TMPDIR_ROOT/home16g"
BP_DECOY_G="$TMPDIR_ROOT/bp-decoy-g"
mkdir -p "$H16G"
printf 'bp-g-keep\n' > "$BP_DECOY_G"
ln -s "$BP_DECOY_G" "$H16G/.bash_profile"
printf '# keep profile untouched\n' > "$H16G/.profile"
out16g="$(PATH="$DARWIN_RC_PATH" HOME="$H16G" SHELL="/bin/bash" sh "$DARWIN_RC_INST")" \
  || fail "Test 16g: darwin bash install should still install binary when ~/.bash_profile is a symlink"
[ -x "$H16G/.local/bin/hogman" ] || fail "Test 16g: hogman binary not installed"
[ "$(cat "$BP_DECOY_G")" = "bp-g-keep" ] || fail "Test 16g: symlink ~/.bash_profile was written through"
[ "$(cat "$H16G/.profile")" = "# keep profile untouched" ] \
  || fail "Test 16g: must not fall through to modify ~/.profile when ~/.bash_profile is a symlink"
printf '%s\n' "$out16g" | grep -Fq "Skipped updating $H16G/.bash_profile" \
  || fail "Test 16g: missing skip notice for symlink ~/.bash_profile: $out16g"
printf '%s\n' "$out16g" | grep -Fq "Run: $EXPECTED_PATH_LINE  (or open a new terminal)" \
  || fail "Test 16g: expected manual export PATH hint when login rc was skipped: $out16g"
if printf '%s\n' "$out16g" | grep -Fq "source ~/."; then
  fail "Test 16g: must not print 'source ~/...' when login rc was skipped: $out16g"
fi

pass "Test 16: macOS bash login-file precedence (~/.bash_profile, ~/.bash_login, ~/.profile + optional ~/.bashrc + symlink guards) and Linux bash (~/.bashrc) verified"

printf '\nALL INSTALLER TESTS PASSED.\n'
