//go:build darwin || linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
)

func TestStartShAutoUpdateAndJoinBehavior(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("POSIX shell test")
	}
	scriptPath, err := filepath.Abs("../join-page/start.sh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Skip("core/join-page/start.sh not found")
	}

	osOut, err := exec.Command("uname", "-s").Output()
	if err != nil {
		t.Fatal(err)
	}
	archOut, err := exec.Command("uname", "-m").Output()
	if err != nil {
		t.Fatal(err)
	}
	binFile := fmt.Sprintf("hogman-%s-%s", strings.TrimSpace(string(osOut)), strings.TrimSpace(string(archOut)))

	// Verify core/join-page/start.sh pins the exact same production Ed25519 keyring as releasesig.
	rawOrigStart, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read start.sh: %v", err)
	}
	wantPinnedPEM := strings.TrimSpace(releasesig.PinnedReleaseEd25519PubKeysPEM)
	pinnedDecl := "HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='" + wantPinnedPEM + "'"
	if !strings.Contains(string(rawOrigStart), pinnedDecl) {
		t.Fatalf("core/join-page/start.sh pinned Ed25519 keyring does not match releasesig.PinnedReleaseEd25519PubKeysPEM")
	}
	if !strings.Contains(string(rawOrigStart), `HOGMAN_BAKED_HOST=""`) {
		t.Fatal(`start.sh missing HOGMAN_BAKED_HOST="" placeholder`)
	}
	// Guard against {n} interval quantifiers in start.sh awk regexes
	// (broken on Debian 12 / Ubuntu 22.04 mawk 1.3.4-20200120).
	if regexp.MustCompile(`/[^/\n]*\{[0-9]+(,[0-9]*)?\}[^/\n]*/`).Match(rawOrigStart) {
		t.Fatal("start.sh contains a non-portable {n} regex interval")
	}

	// Runtime start.sh execution requires OpenSSL 3+ (-rawin) or macOS osascript
	// to verify Ed25519 release signatures. Minimal Go build containers such as
	// deploy/build-bins.sh's golang:1.27-alpine omit openssl; fail closed on
	// GitHub Actions host runners (e2e.yml / macos-client) so full runtime
	// coverage can never silently skip there.
	if !startShEd25519VerifierAvailable() {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("start.sh Ed25519 verifier (OpenSSL 3+ or macOS osascript) missing on GitHub Actions runner")
		}
		t.Skip("skipping start.sh runtime Ed25519 checks: neither OpenSSL 3+ nor macOS osascript is installed in this container")
	}

	// Generate an ephemeral Ed25519 test keypair and substitute ONLY the pinned
	// keyring constant into a temp test copy of start.sh (zero runtime bypass env vars).
	testPub, testPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testPubDER, err := x509.MarshalPKIXPublicKey(testPub)
	if err != nil {
		t.Fatal(err)
	}
	testPubPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: testPubDER})))

	tmp := t.TempDir()
	testScriptPath := filepath.Join(tmp, "start-test.sh")
	testStartSrc := strings.Replace(string(rawOrigStart), pinnedDecl, "HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='"+testPubPEM+"'", 1)
	if err := os.WriteFile(testScriptPath, []byte(testStartSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	scriptPath = testScriptPath

	fakeBinBody := "#!/bin/sh\necho \"FAKE_HOGMAN_ARGS:$*\"\nfor a in \"$@\"; do\n  if [ \"$a\" = \"--link-stdin\" ]; then\n    IFS= read -r line || true\n    echo \"FAKE_HOGMAN_STDIN:$line\"\n  fi\ndone\n"
	sumBytes := sha256.Sum256([]byte(fakeBinBody))
	sumHex := hex.EncodeToString(sumBytes[:])
	sumsBody := fmt.Sprintf("%s  %s\n", sumHex, binFile)

	// Fake curl serves SHA256SUMS, SHA256SUMS.sig, and binary from $FAKE_DL_DIR, logging URLs fetched.
	dlDir := filepath.Join(tmp, "dl")
	_ = os.MkdirAll(dlDir, 0o700)
	writeSignedSums := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dlDir, "SHA256SUMS"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(testPriv, []byte(body))
		if err := os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.sig"), sig, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSignedSums(sumsBody)
	_ = os.WriteFile(filepath.Join(dlDir, binFile), []byte(fakeBinBody), 0o600)

	binDir := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(binDir, 0o700)
	curlStub := `#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "$url" >> "$FAKE_CURL_LOG"
case "$url" in
  */SHA256SUMS.sig|*/hogman-SHA256SUMS.sig)
    [ -f "$FAKE_DL_DIR/fail_pen" ] && case "$url" in *pen1.gate.example.com*) exit 22 ;; esac
    [ -f "$FAKE_DL_DIR/missing_sig" ] && exit 22
    cp "$FAKE_DL_DIR/SHA256SUMS.sig" "$out"
    ;;
  */SHA256SUMS|*/hogman-SHA256SUMS)
    [ -f "$FAKE_DL_DIR/fail_pen" ] && case "$url" in *pen1.gate.example.com*) exit 22 ;; esac
    cp "$FAKE_DL_DIR/SHA256SUMS" "$out"
    ;;
  */hogman-*)
    cp "$FAKE_DL_DIR/$(basename "$url")" "$out"
    ;;
  *) exit 22 ;;
esac
`
	_ = os.WriteFile(filepath.Join(binDir, "curl"), []byte(curlStub), 0o755)

	configBaseFor := func(home string) string {
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, "Library", "Application Support", "hogman")
		}
		return filepath.Join(home, ".config", "hogman")
	}

	runStart := func(home string, extraEnv []string, args ...string) (string, string, error) {
		curlLog := filepath.Join(home, "curl.log")
		_ = os.Remove(curlLog)
		cmd := exec.Command("/bin/sh", append([]string{scriptPath}, args...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Env = append(os.Environ(),
			"HOME="+home,
			"XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
			"PATH="+binDir+":"+os.Getenv("PATH"),
			"FAKE_DL_DIR="+dlDir,
			"FAKE_CURL_LOG="+curlLog,
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		logBytes, _ := os.ReadFile(curlLog)
		return string(out), string(logBytes), err
	}

	// 1. Existing pen + no link arg -> installs ~/hogman from pen host and runs `~/hogman update`.
	home1 := filepath.Join(tmp, "home1")
	pen1Dir := filepath.Join(configBaseFor(home1), "pen1.example.com")
	_ = os.MkdirAll(pen1Dir, 0o700)
	_ = os.WriteFile(filepath.Join(pen1Dir, "config.json"), []byte(`{"zone":"pen1.example.com","login_server":"https://pen1.gate.example.com"}`), 0o600)
	_ = os.WriteFile(filepath.Join(home1, "hogman-join"), []byte("legacy"), 0o700)

	out, curlLog, err := runStart(home1, nil)
	if err != nil {
		t.Fatalf("case 1 (existing pen auto-update) failed: err=%v out=%s", err, out)
	}
	if !strings.Contains(out, "FAKE_HOGMAN_ARGS:update") {
		t.Fatalf("expected ~/hogman update to run, got:\n%s", out)
	}
	if !strings.Contains(out, "delete "+filepath.Join(home1, "hogman-join")) {
		t.Fatalf("expected legacy hogman-join deletion hint, got:\n%s", out)
	}
	if !strings.Contains(curlLog, "https://pen1.gate.example.com/join/dl/SHA256SUMS") {
		t.Fatalf("expected download from pen1 host, curlLog:\n%s", curlLog)
	}

	// 2. Existing pen whose server fails -> falls back to GitHub Releases when HOGMAN_EXPECTED_HOST is unset.
	_ = os.WriteFile(filepath.Join(dlDir, "fail_pen"), []byte("1"), 0o600)
	out, curlLog, err = runStart(home1, nil)
	_ = os.Remove(filepath.Join(dlDir, "fail_pen"))
	if err != nil {
		t.Fatalf("case 2 (fallback to GitHub Releases) failed: err=%v out=%s", err, out)
	}
	if !strings.Contains(out, "FAKE_HOGMAN_ARGS:update") || !strings.Contains(curlLog, "https://github.com/galderwood/hogman/releases/latest/download/hogman-SHA256SUMS") {
		t.Fatalf("expected GitHub Releases fallback + update, out:\n%s\ncurlLog:\n%s", out, curlLog)
	}

	// 3. Existing pen + HOGMAN_EXPECTED_HOST matching a BRAND-NEW pen -> must NOT hijack into update;
	// asks for invite link (fails non-TTY because no link was passed).
	out, _, err = runStart(home1, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"})
	if err == nil || !strings.Contains(out, "no terminal to ask for your invite link") {
		t.Fatalf("case 3 (new pen expected host) should ask for invite link, err=%v out=%s", err, out)
	}

	// 4. Existing pen + explicit link arg -> runs join with link (not update).
	out, _, err = runStart(home1, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "https://pen2.gate.example.com/join#t=abc123", "--no-open")
	if err != nil {
		t.Fatalf("case 4 (explicit link on existing-pen machine) failed: err=%v out=%s", err, out)
	}
	if !strings.Contains(out, "FAKE_HOGMAN_ARGS:join --no-open https://pen2.gate.example.com/join#t=abc123") {
		t.Fatalf("expected join args, got:\n%s", out)
	}

	// 5. Fresh machine (no pens) + no link arg -> fails asking for invite link.
	homeFresh := filepath.Join(tmp, "home-fresh")
	_ = os.MkdirAll(homeFresh, 0o700)
	out, _, err = runStart(homeFresh, nil)
	if err == nil || !strings.Contains(out, "no terminal to ask for your invite link") {
		t.Fatalf("case 5 (fresh machine) should ask for invite link, err=%v out=%s", err, out)
	}

	// 6. Empty tokens (#t=, #k=, #t=&for=share) are rejected before downloading.
	for _, badLink := range []string{
		"https://pen2.gate.example.com/join#t=",
		"https://pen2.gate.example.com/join#k=",
		"https://pen2.gate.example.com/join#t=&for=share",
		"https://pen2.gate.example.com/join#k=&for=share",
	} {
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, badLink)
		if err == nil || curlLog != "" {
			t.Fatalf("case 6 (empty token %q) should fail before curl, err=%v curlLog=%q out=%s", badLink, err, curlLog, out)
		}
	}

	// 7. Compact token expansion (t=<tok>, k=<key>, k=<key>&for=share) with HOGMAN_EXPECTED_HOST.
	for _, tc := range []struct {
		name     string
		token    string
		extra    []string
		wantArgs string
	}{
		{
			name:     "invite token",
			token:    "t=compact123",
			wantArgs: "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#t=compact123",
		},
		{
			name:     "device token",
			token:    "k=hskey_456",
			wantArgs: "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#k=hskey_456",
		},
		{
			name:     "server share token without explicit subcommand routes to join --server",
			token:    "k=hskey_789&for=share",
			wantArgs: "FAKE_HOGMAN_ARGS:join --server https://pen2.gate.example.com/join#k=hskey_789&for=share",
		},
		{
			name:     "share token with flags",
			token:    "k=hskey_789&for=share",
			extra:    []string{"share", "--private-name", "8080", "--note=Mom's photos"},
			wantArgs: "FAKE_HOGMAN_ARGS:share --private-name 8080 --note=Mom's photos https://pen2.gate.example.com/join#k=hskey_789&for=share",
		},
	} {
		args := append([]string{tc.token}, tc.extra...)
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, args...)
		if err != nil || !strings.Contains(out, tc.wantArgs) {
			t.Fatalf("compact case %q failed: err=%v out=%s", tc.name, err, out)
		}
		if !strings.Contains(curlLog, "https://pen2.gate.example.com/join/dl/SHA256SUMS") {
			t.Fatalf("compact case %q fetched unexpected host: %s", tc.name, curlLog)
		}
	}

	// 7b. Compact tokens without HOGMAN_EXPECTED_HOST or with malformed chars are rejected before curl.
	out, curlLog, err = runStart(homeFresh, nil, "t=compact123")
	if err == nil || curlLog != "" {
		t.Fatalf("compact token without HOGMAN_EXPECTED_HOST must fail before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
	}
	for _, badTok := range []string{
		"t=",
		"k=",
		"k=&for=share",
		"t=abc&for=share",
		"k=abc&extra=1",
		"k=abc;id",
		"t=../evil",
	} {
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, badTok)
		if err == nil || curlLog != "" {
			t.Fatalf("bad compact token %q must fail before curl, err=%v curlLog=%q out=%s", badTok, err, curlLog, out)
		}
	}

	// 8. CRLF SHA256SUMS is accepted cleanly.
	writeSignedSums(strings.ReplaceAll(sumsBody, "\n", "\r\n"))
	out, _, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "https://pen2.gate.example.com/join#t=crlfok")
	writeSignedSums(sumsBody)
	if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#t=crlfok") {
		t.Fatalf("case 7 (CRLF SHA256SUMS) failed: err=%v out=%s", err, out)
	}

	// 8. Unwritable $HOME fails cleanly instead of reporting false success (POSIX set -e inside &&/||).
	if os.Geteuid() != 0 {
		roHome := filepath.Join(tmp, "home-ro")
		_ = os.MkdirAll(roHome, 0o500)
		defer os.Chmod(roHome, 0o700)
		out, _, err = runStart(roHome, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "https://pen2.gate.example.com/join#t=rotest")
		if err == nil || !strings.Contains(out, "could not write") {
			t.Fatalf("case 8 (read-only HOME) should fail with write error, err=%v out=%s", err, out)
		}
	}

	// 9. --link-stdin on an existing-pen machine must NOT hijack into update; fails cleanly without /dev/tty.
	out, curlLog, err = runStart(home1, []string{"HOGMAN_EXPECTED_HOST=pen1.gate.example.com"}, "--link-stdin", "share", "media", "8096")
	if err == nil || !strings.Contains(out, "no terminal to ask for your setup link") || curlLog != "" {
		t.Fatalf("case 9a (--link-stdin non-tty) should prompt without curling or updating, err=%v curlLog=%q out=%s", err, curlLog, out)
	}

	// 9b. --link-stdin with a controlling terminal reads link from /dev/tty and passes it via stdin to hogman (never in argv).
	if py, pyErr := exec.LookPath("python3"); pyErr == nil {
		ptyHelper := `import fcntl, os, pty, select, subprocess, sys, termios, time
master, slave = pty.openpty()
def set_ctty():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
proc = subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave, stderr=slave, close_fds=True, preexec_fn=set_ctty)
os.close(slave)
buf = bytearray()
sent = False
deadline = time.time() + 10.0
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        if not sent and b"Paste your setup link" in buf:
            os.write(master, b"k=ptykey99&for=share\n")
            sent = True
    if proc.poll() is not None:
        while True:
            r, _, _ = select.select([master], [], [], 0.05)
            if not r:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
        break
os.close(master)
sys.stdout.buffer.write(buf)
sys.exit(proc.wait())
`
		curlLog := filepath.Join(home1, "curl-pty.log")
		_ = os.Remove(curlLog)
		cmd := exec.Command(py, "-c", ptyHelper, "/bin/sh", scriptPath, "--link-stdin", "share", "media", "8096")
		cmd.Env = append(os.Environ(),
			"HOME="+home1,
			"XDG_CONFIG_HOME="+filepath.Join(home1, ".config"),
			"PATH="+binDir+":"+os.Getenv("PATH"),
			"FAKE_DL_DIR="+dlDir,
			"FAKE_CURL_LOG="+curlLog,
			"HOGMAN_EXPECTED_HOST=pen1.gate.example.com",
		)
		ptyOut, ptyErr := cmd.CombinedOutput()
		if ptyErr != nil {
			t.Fatalf("case 9b (--link-stdin pty) failed: err=%v out=%s", ptyErr, string(ptyOut))
		}
		got := string(ptyOut)
		if !strings.Contains(got, "FAKE_HOGMAN_ARGS:share media 8096 --link-stdin") {
			t.Fatalf("case 9b expected --link-stdin args without secret in argv, got:\n%s", got)
		}
		if !strings.Contains(got, "FAKE_HOGMAN_STDIN:https://pen1.gate.example.com/join#k=ptykey99&for=share") {
			t.Fatalf("case 9b expected expanded link on stdin, got:\n%s", got)
		}
	}

	// 10. Pen codes: compact c=<code>, bare <pen>/<code> hard-pin, explicit <host>/<code> fail-closed,
	// and full https://<host>/join#c=<code>.
	{
		// 10a. Compact c=<code> expands with HOGMAN_EXPECTED_HOST and normalizes Crockford confusables.
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "c=K7M4-O9I2-L3W8")
		if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#c=k7m4-0912-13w8") {
			t.Fatalf("case 10a (compact c=) failed: err=%v out=%s", err, out)
		}
		if !strings.Contains(curlLog, "https://pen2.gate.example.com/join/dl/SHA256SUMS") {
			t.Fatalf("case 10a fetched unexpected host: %s", curlLog)
		}

		// 10b. Compact c=<code> without HOGMAN_EXPECTED_HOST fails before curl.
		out, curlLog, err = runStart(homeFresh, nil, "c=k7m4-p9x2-q3w8")
		if err == nil || curlLog != "" {
			t.Fatalf("case 10b (compact c= unpinned) must fail before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
		}

		// 10c. Bare <pen>/<code> hard-pins to <pen>.gate.hogman.network and IGNORES HOGMAN_GATE_DOMAIN.
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_GATE_DOMAIN=evil.example.com"}, "bobo/k7m4-p9x2-q3w8")
		if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://bobo.gate.hogman.network/join#c=k7m4-p9x2-q3w8") {
			t.Fatalf("case 10c (bare pen/code) failed: err=%v out=%s", err, out)
		}
		if !strings.Contains(curlLog, "https://bobo.gate.hogman.network/join/dl/SHA256SUMS") {
			t.Fatalf("case 10c must hard-pin to gate.hogman.network (ignoring HOGMAN_GATE_DOMAIN), curlLog=%s", curlLog)
		}

		// 10d. Bare <pen>/<code> with mismatched HOGMAN_EXPECTED_HOST fails before curl.
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=other.gate.hogman.network"}, "bobo/k7m4-p9x2-q3w8")
		if err == nil || !strings.Contains(out, "refusing link for bobo.gate.hogman.network") || curlLog != "" {
			t.Fatalf("case 10d (bare pen/code mismatch) must refuse before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
		}

		// 10e. Explicit dotted <host>/<code> FAILS CLOSED without HOGMAN_EXPECTED_HOST.
		out, curlLog, err = runStart(homeFresh, nil, "evil.example.com/k7m4-p9x2-q3w8")
		if err == nil || curlLog != "" {
			t.Fatalf("case 10e (unpinned explicit host/code) must fail closed before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
		}

		// 10f. Explicit dotted <host>/<code> succeeds ONLY when HOGMAN_EXPECTED_HOST matches.
		out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=staging.example.com"}, "staging.example.com/k7m4-p9x2-q3w8")
		if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://staging.example.com/join#c=k7m4-p9x2-q3w8") {
			t.Fatalf("case 10f (pinned explicit host/code) failed: err=%v out=%s", err, out)
		}
		if !strings.Contains(curlLog, "https://staging.example.com/join/dl/SHA256SUMS") {
			t.Fatalf("case 10f fetched unexpected host: %s", curlLog)
		}

		// 10g. Malformed / mixed / forbidden #c= inputs are rejected before curl.
		for _, bad := range []string{
			"c=",
			"c=k7m4-p9x2-q3wu", // 'u' invalid in Crockford base32
			"c=k7m4-p9x2-q3w8&for=share",
			"https://pen2.gate.example.com/join#c=",
			"https://pen2.gate.example.com/join#c=k7m4-p9x2-q3wu",
			"https://pen2.gate.example.com/join#c=k7m4-p9x2-q3w8&for=share",
			"-bad/k7m4-p9x2-q3w8",
		} {
			out, curlLog, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, bad)
			if err == nil || curlLog != "" {
				t.Fatalf("case 10g (bad pen code %q) must fail before curl, err=%v curlLog=%q out=%s", bad, err, curlLog, out)
			}
		}
	}

	// 11. Baked HOGMAN_BAKED_HOST (as served by registrar GET /start) pins the host
	// without requiring HOGMAN_EXPECTED_HOST, expands d=/s=/i=/c= short codes,
	// strips &fresh=1, and rejects mismatched HOGMAN_EXPECTED_HOST or cross-host links.
	{
		rawStart, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read start.sh: %v", err)
		}
		bakedSrc := strings.Replace(string(rawStart), `HOGMAN_BAKED_HOST=""`, `HOGMAN_BAKED_HOST="pen2.gate.example.com"`, 1)
		if bakedSrc == string(rawStart) {
			t.Fatal("start.sh missing HOGMAN_BAKED_HOST=\"\" placeholder")
		}
		bakedScript := filepath.Join(tmp, "start-baked.sh")
		if err := os.WriteFile(bakedScript, []byte(bakedSrc), 0o755); err != nil {
			t.Fatal(err)
		}
		runBaked := func(extraEnv []string, args ...string) (string, string, error) {
			curlLog := filepath.Join(homeFresh, "curl-baked.log")
			_ = os.Remove(curlLog)
			cmd := exec.Command("/bin/sh", append([]string{bakedScript}, args...)...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.Env = append(os.Environ(),
				"HOME="+homeFresh,
				"XDG_CONFIG_HOME="+filepath.Join(homeFresh, ".config"),
				"PATH="+binDir+":"+os.Getenv("PATH"),
				"FAKE_DL_DIR="+dlDir,
				"FAKE_CURL_LOG="+curlLog,
			)
			cmd.Env = append(cmd.Env, extraEnv...)
			out, err := cmd.CombinedOutput()
			logged, _ := os.ReadFile(curlLog)
			return string(out), string(logged), err
		}

		// 11a. d=, i=, s= expand against HOGMAN_BAKED_HOST with zero env vars.
		for _, tc := range []struct {
			args     []string
			wantArgs string
		}{
			{[]string{"d=K7M4-O9I2-L3W8"}, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#d=k7m4-0912-13w8"},
			{[]string{"i=k7m4-p9x2-q3w8"}, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#i=k7m4-p9x2-q3w8"},
			{[]string{"s=k7m4-p9x2-q3w8"}, "FAKE_HOGMAN_ARGS:join --server https://pen2.gate.example.com/join#s=k7m4-p9x2-q3w8"},
			{[]string{"s=k7m4-p9x2-q3w8", "share", "photos", "8080"}, "FAKE_HOGMAN_ARGS:share photos 8080 https://pen2.gate.example.com/join#s=k7m4-p9x2-q3w8"},
			{[]string{"https://pen2.gate.example.com/join#d=k7m4-p9x2-q3w8&fresh=1"}, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#d=k7m4-p9x2-q3w8"},
		} {
			out, curlLog, err := runBaked(nil, tc.args...)
			if err != nil || !strings.Contains(out, tc.wantArgs) {
				t.Fatalf("case 11a (%v) failed: err=%v out=%s", tc.args, err, out)
			}
			if !strings.Contains(curlLog, "https://pen2.gate.example.com/join/dl/SHA256SUMS") {
				t.Fatalf("case 11a (%v) wrong download host: %s", tc.args, curlLog)
			}
		}

		// 11b. Mismatched HOGMAN_EXPECTED_HOST against HOGMAN_BAKED_HOST fails before curl.
		out, curlLog, err := runBaked([]string{"HOGMAN_EXPECTED_HOST=evil.example.com"}, "d=k7m4-p9x2-q3w8")
		if err == nil || !strings.Contains(out, "refusing: script is pinned to pen2.gate.example.com") || curlLog != "" {
			t.Fatalf("case 11b (baked/expected conflict) must refuse before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
		}

		// 11c. Cross-host link against HOGMAN_BAKED_HOST fails before curl.
		out, curlLog, err = runBaked(nil, "https://evil.example.com/join#d=k7m4-p9x2-q3w8")
		if err == nil || !strings.Contains(out, "refusing link for evil.example.com") || curlLog != "" {
			t.Fatalf("case 11c (cross-host link on baked script) must refuse before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
		}
	}

	// 12. SHA256SUMS parsing: binary-mode (*), uppercase hex + CRLF, malformed
	// entries rejected, and duplicate target entries refused fail-closed.
	{
		rawStart, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read start.sh: %v", err)
		}
		// Guard against {n} interval quantifiers in start.sh awk regexes
		// (broken on Debian 12 / Ubuntu 22.04 mawk 1.3.4-20200120).
		if regexp.MustCompile(`/[^/\n]*\{[0-9]+(,[0-9]*)?\}[^/\n]*/`).Match(rawStart) {
			t.Fatal("start.sh contains a non-portable {n} regex interval")
		}

		// 12a. Binary-mode asterisk + uppercase hex + CRLF + near-match noise succeeds.
		origSums := sumsBody
		defer writeSignedSums(origSums)

		mixedSums := fmt.Sprintf(
			"%s  %s.bak\n%s  %s\n%s %s\n%s *%s\r\n",
			strings.Repeat("a", 64), binFile,
			sumHex[:63], binFile, // 63 hex chars: ignored
			sumHex, binFile, // single space: ignored
			strings.ToUpper(sumHex), binFile, // valid binary-mode uppercase CRLF
		)
		writeSignedSums(mixedSums)
		out, _, err := runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "t=abc123")
		if err != nil || !strings.Contains(out, "checked: SHA-256 matches") {
			t.Fatalf("case 12a (binary-mode uppercase CRLF SHA256SUMS) failed: err=%v out=%s", err, out)
		}

		// 12b. Duplicate SHA256SUMS entries for the same binary fail closed.
		dupSums := fmt.Sprintf("%s  %s\n%s  %s\n", sumHex, binFile, strings.Repeat("b", 64), binFile)
		writeSignedSums(dupSums)
		out, _, err = runStart(homeFresh, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "t=abc123")
		if err == nil || !strings.Contains(out, "more than once") {
			t.Fatalf("case 12b (duplicate SHA256SUMS) must fail closed, err=%v out=%s", err, out)
		}
		writeSignedSums(origSums)
	}

	// 13. Pinned Ed25519 release signature verification fails closed on missing,
	// tampered, wrong-key, or corrupted signatures, supports multi-key rotation,
	// and works via the stock macOS LibreSSL/JXA fallback as well as OpenSSL 3+.
	{
		sigHome := filepath.Join(tmp, "home-sig")
		_ = os.MkdirAll(sigHome, 0o700)

		// 13a. Missing SHA256SUMS.sig fails closed BEFORE installing binary.
		_ = os.WriteFile(filepath.Join(dlDir, "missing_sig"), []byte("1"), 0o600)
		out, _, err := runStart(sigHome, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "t=sigmissing")
		_ = os.Remove(filepath.Join(dlDir, "missing_sig"))
		if err == nil || !strings.Contains(out, "missing release signature") {
			t.Fatalf("case 13a (missing .sig) must fail closed, err=%v out=%s", err, out)
		}
		if _, serr := os.Stat(filepath.Join(sigHome, "hogman")); !os.IsNotExist(serr) {
			t.Fatalf("case 13a must not install ~/hogman on missing .sig")
		}

		// 13b. Zeroed / wrong-length / flipped-bit signature fails closed.
		validSig := ed25519.Sign(testPriv, []byte(sumsBody))
		flippedSig := append([]byte(nil), validSig...)
		flippedSig[10] ^= 0x01
		_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
		wrongKeySig := ed25519.Sign(otherPriv, []byte(sumsBody))
		for _, tc := range []struct {
			name string
			sig  []byte
		}{
			{"short_sig", validSig[:63]},
			{"zero_sig", make([]byte, 64)},
			{"flipped_sig", flippedSig},
			{"wrong_key_sig", wrongKeySig},
		} {
			_ = os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.sig"), tc.sig, 0o600)
			out, _, err := runStart(sigHome, []string{"HOGMAN_EXPECTED_HOST=pen2.gate.example.com"}, "t=sigbad")
			if err == nil || !strings.Contains(out, "release signature verification failed") {
				t.Fatalf("case 13b (%s) must fail closed, err=%v out=%s", tc.name, err, out)
			}
			if _, serr := os.Stat(filepath.Join(sigHome, "hogman")); !os.IsNotExist(serr) {
				t.Fatalf("case 13b (%s) must not install ~/hogman", tc.name)
			}
		}
		writeSignedSums(sumsBody)

		// 13c. Multi-key append-rotate-retire keyring accepts signature from 2nd pinned key.
		rotPub, rotPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rotDER, _ := x509.MarshalPKIXPublicKey(rotPub)
		rotPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rotDER})))
		multiScript := filepath.Join(tmp, "start-multi.sh")
		multiSrc := strings.Replace(string(rawOrigStart), pinnedDecl, "HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='"+testPubPEM+"\n"+rotPEM+"'", 1)
		_ = os.WriteFile(multiScript, []byte(multiSrc), 0o755)
		_ = os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.sig"), ed25519.Sign(rotPriv, []byte(sumsBody)), 0o600)
		cmdMulti := exec.Command("/bin/sh", multiScript, "t=rotok")
		cmdMulti.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmdMulti.Env = append(os.Environ(),
			"HOME="+sigHome,
			"XDG_CONFIG_HOME="+filepath.Join(sigHome, ".config"),
			"PATH="+binDir+":"+os.Getenv("PATH"),
			"FAKE_DL_DIR="+dlDir,
			"FAKE_CURL_LOG="+filepath.Join(sigHome, "curl-multi.log"),
			"HOGMAN_EXPECTED_HOST=pen2.gate.example.com",
		)
		if multiOut, merr := cmdMulti.CombinedOutput(); merr != nil || !strings.Contains(string(multiOut), "release signature matches pinned key") {
			t.Fatalf("case 13c (multi-key rotation) failed: err=%v out=%s", merr, string(multiOut))
		}
		writeSignedSums(sumsBody)

		// 13d. Stock macOS LibreSSL fallback (no openssl -rawin) verifies via /usr/bin/osascript + /usr/bin/shasum.
		if runtime.GOOS == "darwin" {
			libreBinDir := filepath.Join(tmp, "bin-libressl")
			_ = os.MkdirAll(libreBinDir, 0o700)
			_ = os.WriteFile(filepath.Join(libreBinDir, "curl"), []byte(curlStub), 0o755)
			// Shim openssl to /usr/bin/openssl (stock LibreSSL without -rawin) so JXA path executes.
			_ = os.WriteFile(filepath.Join(libreBinDir, "openssl"), []byte("#!/bin/sh\nexec /usr/bin/openssl \"$@\"\n"), 0o755)
			jxaHome := filepath.Join(tmp, "home-jxa")
			_ = os.MkdirAll(jxaHome, 0o700)
			runJXA := func(args ...string) (string, error) {
				c := exec.Command("/bin/sh", append([]string{scriptPath}, args...)...)
				c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
				c.Env = append(os.Environ(),
					"HOME="+jxaHome,
					"XDG_CONFIG_HOME="+filepath.Join(jxaHome, ".config"),
					"PATH="+libreBinDir+":/usr/bin:/bin",
					"FAKE_DL_DIR="+dlDir,
					"FAKE_CURL_LOG="+filepath.Join(jxaHome, "curl.log"),
					"HOGMAN_EXPECTED_HOST=pen2.gate.example.com",
				)
				b, e := c.CombinedOutput()
				return string(b), e
			}
			if jxaOut, jerr := runJXA("t=jxaok"); jerr != nil || !strings.Contains(jxaOut, "release signature matches pinned key") {
				t.Fatalf("case 13d (macOS LibreSSL/JXA valid sig) failed: err=%v out=%s", jerr, jxaOut)
			}
			_ = os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.sig"), flippedSig, 0o600)
			if jxaOut, jerr := runJXA("t=jxabad"); jerr == nil || !strings.Contains(jxaOut, "release signature verification failed") {
				t.Fatalf("case 13d (macOS LibreSSL/JXA flipped sig) must fail closed: err=%v out=%s", jerr, jxaOut)
			}
			writeSignedSums(sumsBody)
		}

		// 13e. Bare <pen>/<code> passed with 'share' expands to #s= (not #c=).
		out, _, err = runStart(sigHome, []string{"HOGMAN_EXPECTED_HOST=bobo.gate.hogman.network"}, "bobo/k7m4-p9x2-q3w8", "share", "photos", "8080")
		if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:share photos 8080 https://bobo.gate.hogman.network/join#s=k7m4-p9x2-q3w8") {
			t.Fatalf("case 13e (bare pen/code with share) failed: err=%v out=%s", err, out)
		}
	}
}

func startShEd25519VerifierAvailable() bool {
	if _, err := exec.LookPath("openssl"); err == nil {
		out, _ := exec.Command("openssl", "pkeyutl", "-help").CombinedOutput()
		if strings.Contains(string(out), "-rawin") {
			return true
		}
		if runtime.GOOS == "darwin" {
			if _, err := os.Stat("/usr/bin/osascript"); err == nil {
				if _, err := os.Stat("/usr/bin/shasum"); err == nil {
					return true
				}
			}
		}
	}
	return false
}
