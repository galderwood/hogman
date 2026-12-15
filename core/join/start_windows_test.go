//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
)

const fakeCurlSrc = `package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	var out, url, writeOut string
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-o" && i+1 < len(args):
			out = args[i+1]
			i++
		case args[i] == "-w" && i+1 < len(args):
			writeOut = args[i+1]
			i++
		case strings.HasPrefix(args[i], "https://") || strings.HasPrefix(args[i], "http://"):
			url = args[i]
		}
	}
	if logPath := os.Getenv("FAKE_CURL_LOG"); logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.WriteString(url + "\n")
			_ = f.Close()
		}
	}
	if redirBase := os.Getenv("FAKE_REDIRECT_BASE"); redirBase != "" && strings.HasPrefix(url, "https://github.com/") {
		if writeOut != "" {
			idx := strings.LastIndex(url, "/")
			base := ""
			if idx >= 0 {
				base = url[idx+1:]
			}
			fmt.Printf("302\n%s/%s\n", strings.TrimRight(redirBase, "/"), base)
			return
		}
	}
	dlDir := os.Getenv("FAKE_DL_DIR")
	var src string
	switch {
	case strings.HasSuffix(url, "/SHA256SUMS.sig") || strings.HasSuffix(url, "/hogman-SHA256SUMS.sig"):
		if _, err := os.Stat(filepath.Join(dlDir, "fail_pen")); err == nil && strings.Contains(url, "pen1.gate.example.com") {
			os.Exit(22)
		}
		if _, err := os.Stat(filepath.Join(dlDir, "missing_sig")); err == nil {
			os.Exit(22)
		}
		if _, err := os.Stat(filepath.Join(dlDir, "bad_sums")); err == nil {
			src = filepath.Join(dlDir, "SHA256SUMS.bad.sig")
		} else {
			src = filepath.Join(dlDir, "SHA256SUMS.sig")
		}
	case strings.HasSuffix(url, "/SHA256SUMS") || strings.HasSuffix(url, "/hogman-SHA256SUMS"):
		if _, err := os.Stat(filepath.Join(dlDir, "fail_pen")); err == nil && strings.Contains(url, "pen1.gate.example.com") {
			os.Exit(22)
		}
		if _, err := os.Stat(filepath.Join(dlDir, "bad_sums")); err == nil {
			src = filepath.Join(dlDir, "SHA256SUMS.bad")
		} else {
			src = filepath.Join(dlDir, "SHA256SUMS")
		}
	case strings.Contains(url, "/hogman-"):
		idx := strings.LastIndex(url, "/")
		src = filepath.Join(dlDir, url[idx+1:])
	default:
		os.Exit(22)
	}
	in, err := os.Open(src)
	if err != nil {
		os.Exit(22)
	}
	defer in.Close()
	w, err := os.Create(out)
	if err != nil {
		os.Exit(23)
	}
	defer w.Close()
	if _, err := io.Copy(w, in); err != nil {
		os.Exit(23)
	}
	if writeOut != "" {
		fmt.Printf("200\n\n")
	}
}
`

const fakeHogmanSrc = `package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	fmt.Printf("FAKE_HOGMAN_ARGS:%s\n", strings.Join(os.Args[1:], " "))
	for _, a := range os.Args[1:] {
		if a == "--link-stdin" {
			b, _ := io.ReadAll(os.Stdin)
			fmt.Printf("FAKE_HOGMAN_STDIN:%s\n", strings.TrimSpace(string(b)))
			break
		}
	}
}
`

func buildTestHelperExe(t *testing.T, dir, name, src string) string {
	t.Helper()
	srcPath := filepath.Join(dir, name+".go")
	outPath := filepath.Join(dir, name+".exe")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcPath)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper %s: %v\n%s", name, err, string(out))
	}
	return outPath
}

func TestStartPs1PureASCII(t *testing.T) {
	scriptPath, err := filepath.Abs("../join-page/start.ps1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range b {
		if c > 0x7f {
			t.Fatalf("start.ps1 contains non-ASCII byte 0x%02x at offset %d (keep 7-bit ASCII for PowerShell 5.1 codepage safety)", c, i)
		}
	}
}

func TestStartPs1BehaviorAndSecurity(t *testing.T) {
	scriptPath, err := filepath.Abs("../join-page/start.ps1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Skip("core/join-page/start.ps1 not found")
	}

	var arch string
	switch runtime.GOARCH {
	case "amd64":
		arch = "amd64"
	case "arm64":
		arch = "arm64"
	default:
		t.Skipf("unsupported Windows test arch %s", runtime.GOARCH)
	}
	binFile := fmt.Sprintf("hogman-windows-%s.exe", arch)

	// Verify core/join-page/start.ps1 pins the exact same production Ed25519 keyring as releasesig.
	rawOrigStart, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read start.ps1: %v", err)
	}
	wantPinnedPEM := strings.TrimSpace(releasesig.PinnedReleaseEd25519PubKeysPEM)
	pinnedDecl := "$HogmanReleaseEd25519PubKeysPEM = @'\n" + wantPinnedPEM + "\n'@"
	normalizedOrig := strings.ReplaceAll(string(rawOrigStart), "\r\n", "\n")
	if !strings.Contains(normalizedOrig, pinnedDecl) {
		t.Fatalf("core/join-page/start.ps1 pinned Ed25519 keyring does not match releasesig.PinnedReleaseEd25519PubKeysPEM")
	}

	// Generate an ephemeral Ed25519 test keypair and substitute ONLY the pinned
	// keyring constant into a temp test copy of start.ps1 (zero runtime bypass env vars).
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
	testScriptPath := filepath.Join(tmp, "start-test.ps1")
	testStartSrc := strings.Replace(normalizedOrig, pinnedDecl, "$HogmanReleaseEd25519PubKeysPEM = @'\n"+testPubPEM+"\n'@", 1)
	if err := os.WriteFile(testScriptPath, []byte(testStartSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	scriptPath = testScriptPath

	buildDir := filepath.Join(tmp, "build")
	binDir := filepath.Join(tmp, "bin")
	dlDir := filepath.Join(tmp, "dl")
	for _, d := range []string{buildDir, binDir, dlDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Build real Windows PE stubs for curl.exe and hogman.exe.
	curlExe := buildTestHelperExe(t, buildDir, "curl", fakeCurlSrc)
	if err := os.Rename(curlExe, filepath.Join(binDir, "curl.exe")); err != nil {
		t.Fatal(err)
	}
	fakeHogmanExe := buildTestHelperExe(t, buildDir, "hogman", fakeHogmanSrc)
	fakeBinBytes, err := os.ReadFile(fakeHogmanExe)
	if err != nil {
		t.Fatal(err)
	}
	sumBytes := sha256.Sum256(fakeBinBytes)
	sumHex := hex.EncodeToString(sumBytes[:])
	sumsBody := fmt.Sprintf("# hogman-release-version: 2026.12.14-aaaaaaa\n# hogman-release-serial: 1797200000\n%s  %s\n", sumHex, binFile)
	badSumsBody := fmt.Sprintf("# hogman-release-version: 2026.12.14-aaaaaaa\n# hogman-release-serial: 1797200000\n%s  %s\n", strings.Repeat("0", 64), binFile)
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
	if err := os.WriteFile(filepath.Join(dlDir, binFile), fakeBinBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	writeSignedSums(sumsBody)
	if err := os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.bad"), []byte(badSumsBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.bad.sig"), ed25519.Sign(testPriv, []byte(badSumsBody)), 0o600); err != nil {
		t.Fatal(err)
	}

	var shells []string
	for _, candidate := range []string{"powershell.exe", "pwsh.exe"} {
		if p, err := exec.LookPath(candidate); err == nil {
			shells = append(shells, p)
		}
	}
	if len(shells) == 0 {
		t.Fatal("neither powershell.exe nor pwsh.exe found on Windows runner")
	}

	mergeEnv := func(base []string, overrides map[string]string, dropKeys ...string) []string {
		drop := make(map[string]bool, len(overrides)+len(dropKeys))
		for k := range overrides {
			drop[strings.ToUpper(k)] = true
		}
		for _, k := range dropKeys {
			drop[strings.ToUpper(k)] = true
		}
		out := make([]string, 0, len(base)+len(overrides))
		for _, kv := range base {
			if k, _, ok := strings.Cut(kv, "="); ok && drop[strings.ToUpper(k)] {
				continue
			}
			out = append(out, kv)
		}
		for k, v := range overrides {
			out = append(out, k+"="+v)
		}
		return out
	}

	for _, shellExe := range shells {
		shellName := filepath.Base(shellExe)
		t.Run(shellName, func(t *testing.T) {
			dropForShell := []string{}
			if strings.EqualFold(shellName, "powershell.exe") {
				// Prevent a parent pwsh (PS 7) PSModulePath from poisoning Windows PowerShell 5.1.
				dropForShell = append(dropForShell, "PSModulePath")
			}
			runStart := func(home string, extraEnv map[string]string, psArgs ...string) (string, string, error) {
				curlLog := filepath.Join(home, "curl.log")
				_ = os.Remove(curlLog)
				appData := filepath.Join(home, "AppData", "Roaming")
				tempDir := filepath.Join(home, "Temp")
				_ = os.MkdirAll(appData, 0o700)
				_ = os.MkdirAll(tempDir, 0o700)

				args := append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath}, psArgs...)
				cmd := exec.Command(shellExe, args...)
				cmd.Stdin = strings.NewReader("")
				overrides := map[string]string{
					"USERPROFILE":   home,
					"HOME":          home,
					"APPDATA":       appData,
					"TEMP":          tempDir,
					"TMP":           tempDir,
					"PATH":          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
					"FAKE_DL_DIR":   dlDir,
					"FAKE_CURL_LOG": curlLog,
				}
				for k, v := range extraEnv {
					overrides[k] = v
				}
				cmd.Env = mergeEnv(os.Environ(), overrides, dropForShell...)
				out, err := cmd.CombinedOutput()
				logBytes, _ := os.ReadFile(curlLog)
				return string(out), string(logBytes), err
			}

			// 1. Existing pen + no link -> installs %USERPROFILE%\hogman.exe from pen host and runs `hogman.exe update`.
			home1 := filepath.Join(tmp, shellName+"-home1")
			pen1Dir := filepath.Join(home1, "AppData", "Roaming", "hogman", "pen1.example.com")
			if err := os.MkdirAll(pen1Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(pen1Dir, "config.json"), []byte(`{"zone":"pen1.example.com","login_server":"https://pen1.gate.example.com"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home1, "hogman-join.exe"), []byte("legacy"), 0o600); err != nil {
				t.Fatal(err)
			}

			out, curlLog, err := runStart(home1, nil)
			if err != nil {
				t.Fatalf("case 1 (existing pen auto-update) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(out, "FAKE_HOGMAN_ARGS:update") {
				t.Fatalf("case 1: expected hogman.exe update, got:\n%s", out)
			}
			if !strings.Contains(out, "delete "+filepath.Join(home1, "hogman-join.exe")) {
				t.Fatalf("case 1: expected legacy hogman-join.exe deletion hint, got:\n%s", out)
			}
			if !strings.Contains(curlLog, "https://pen1.gate.example.com/join/dl/SHA256SUMS") {
				t.Fatalf("case 1: expected download from pen1 host, curlLog:\n%s", curlLog)
			}

			// 2. Existing pen whose server fails -> falls back to GitHub Releases when ExpectedHost is unset.
			_ = os.WriteFile(filepath.Join(dlDir, "fail_pen"), []byte("1"), 0o600)
			out, curlLog, err = runStart(home1, nil)
			_ = os.Remove(filepath.Join(dlDir, "fail_pen"))
			if err != nil {
				t.Fatalf("case 2 (GitHub Releases fallback) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(out, "FAKE_HOGMAN_ARGS:update") || !strings.Contains(curlLog, "https://github.com/galderwood/hogman/releases/latest/download/hogman-SHA256SUMS") {
				t.Fatalf("case 2: expected GitHub Releases fallback + update, out:\n%s\ncurlLog:\n%s", out, curlLog)
			}

			// 3. Existing pen + -ExpectedHost for a BRAND-NEW pen -> must NOT hijack into update; fails non-interactive.
			out, _, err = runStart(home1, nil, "-ExpectedHost", "pen2.gate.example.com")
			if err == nil || !strings.Contains(out, "no terminal to ask for your invite link") {
				t.Fatalf("case 3 (new pen expected host) should ask for invite link, err=%v out=%s", err, out)
			}

			// 4. Explicit share link + share args -> downloads from pen2 and invokes hogman.exe share blog 8080 <link>.
			shareLink := "https://pen2.gate.example.com/join#k=abc123&for=share"
			out, curlLog, err = runStart(home1, nil, "-ExpectedHost", "pen2.gate.example.com", shareLink, "share", "blog", "8080")
			if err != nil {
				t.Fatalf("case 4 (explicit share link) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(out, "FAKE_HOGMAN_ARGS:share blog 8080 "+shareLink) {
				t.Fatalf("case 4: expected share args, got:\n%s", out)
			}
			if !strings.Contains(curlLog, "https://pen2.gate.example.com/join/dl/"+binFile) {
				t.Fatalf("case 4: expected download from pen2, curlLog:\n%s", curlLog)
			}

			// 4b. Compact share token (k=<key>&for=share) expands with -ExpectedHost and forwards flags cleanly.
			out, curlLog, err = runStart(home1, nil, "-ExpectedHost", "pen2.gate.example.com", "k=abc123&for=share", "share", "--private-name", "8080", "--note=Mom's photos")
			if err != nil {
				t.Fatalf("case 4b (compact share token) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(out, "FAKE_HOGMAN_ARGS:share --private-name 8080 --note=Mom's photos "+shareLink) {
				t.Fatalf("case 4b: expected expanded share args, got:\n%s", out)
			}
			if !strings.Contains(curlLog, "https://pen2.gate.example.com/join/dl/"+binFile) {
				t.Fatalf("case 4b: expected download from pen2, curlLog:\n%s", curlLog)
			}

			// 4c. Compact token without -ExpectedHost must be rejected before downloading.
			out, curlLog, err = runStart(home1, nil, "t=abc123")
			if err == nil || strings.TrimSpace(curlLog) != "" {
				t.Fatalf("case 4c (compact token without ExpectedHost) should fail before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
			}

			// 4d. -LinkStdin reads link from stdin, skips auto-update even on existing pen,
			// and pipes the expanded link to hogman.exe --link-stdin without putting it in argv.
			{
				curlLog := filepath.Join(home1, "curl-stdin.log")
				_ = os.Remove(curlLog)
				appData := filepath.Join(home1, "AppData", "Roaming")
				tempDir := filepath.Join(home1, "Temp")
				args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath,
					"-ExpectedHost", "pen1.gate.example.com", "-LinkStdin", "share", "media", "8096"}
				cmd := exec.Command(shellExe, args...)
				cmd.Stdin = strings.NewReader("k=winstdin99&for=share\n")
				cmd.Env = mergeEnv(os.Environ(), map[string]string{
					"USERPROFILE":   home1,
					"HOME":          home1,
					"APPDATA":       appData,
					"TEMP":          tempDir,
					"TMP":           tempDir,
					"PATH":          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
					"FAKE_DL_DIR":   dlDir,
					"FAKE_CURL_LOG": curlLog,
				}, dropForShell...)
				outBytes, err := cmd.CombinedOutput()
				got := string(outBytes)
				if err != nil {
					t.Fatalf("case 4d (-LinkStdin) failed: err=%v out=%s", err, got)
				}
				if !strings.Contains(got, "FAKE_HOGMAN_ARGS:share media 8096 --link-stdin") {
					t.Fatalf("case 4d expected --link-stdin args without secret in argv, got:\n%s", got)
				}
				if !strings.Contains(got, "FAKE_HOGMAN_STDIN:https://pen1.gate.example.com/join#k=winstdin99&for=share") {
					t.Fatalf("case 4d expected expanded link on stdin, got:\n%s", got)
				}
			}

			// 5. Scriptblock invocation (exact /join one-liner mechanism) must survive in an
			// interactive PowerShell session on BOTH success and error paths without closing the shell.
			sbHome := filepath.Join(tmp, shellName+"-sb")
			_ = os.MkdirAll(filepath.Join(sbHome, "AppData", "Roaming"), 0o700)
			_ = os.MkdirAll(filepath.Join(sbHome, "Temp"), 0o700)
			escapedScript := strings.ReplaceAll(scriptPath, "'", "''")
			runScriptBlockSession := func(invocation string) (string, error) {
				cmd := exec.Command(shellExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
					fmt.Sprintf("$s = [System.IO.File]::ReadAllText('%s'); %s; [Console]::Out.WriteLine(\"STILL-ALIVE:$LASTEXITCODE\")",
						escapedScript, invocation))
				cmd.Stdin = strings.NewReader("")
				cmd.Env = mergeEnv(os.Environ(), map[string]string{
					"USERPROFILE": sbHome,
					"HOME":        sbHome,
					"APPDATA":     filepath.Join(sbHome, "AppData", "Roaming"),
					"TEMP":        filepath.Join(sbHome, "Temp"),
					"TMP":         filepath.Join(sbHome, "Temp"),
					"PATH":        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
					"FAKE_DL_DIR": dlDir,
				}, dropForShell...)
				outBytes, err := cmd.CombinedOutput()
				return string(outBytes), err
			}
			// 5a. Success path: runs hogman.exe, sets $LASTEXITCODE=0, and caller session stays alive.
			if sbOut, err := runScriptBlockSession(`& ([scriptblock]::Create($s)) -ExpectedHost 'pen2.gate.example.com' 'https://pen2.gate.example.com/join#t=tok123'`); err != nil ||
				!strings.Contains(sbOut, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#t=tok123") ||
				!strings.Contains(sbOut, "STILL-ALIVE:0") {
				t.Fatalf("case 5a (scriptblock success survival) failed: err=%v out=%s", err, sbOut)
			}
			// 5b. Error path (host mismatch): prints ERROR, sets $LASTEXITCODE=1, and caller session stays alive.
			if sbOut, err := runScriptBlockSession(`& ([scriptblock]::Create($s)) -ExpectedHost 'pen2.gate.example.com' 'https://evil.example.com/join#t=tok123'`); err != nil ||
				!strings.Contains(sbOut, "ERROR: refusing link for evil.example.com") ||
				!strings.Contains(sbOut, "STILL-ALIVE:1") {
				t.Fatalf("case 5b (scriptblock error survival) failed: err=%v out=%s", err, sbOut)
			}
			// 5c. Direct .ps1 file call error path: sets $LASTEXITCODE=1 and caller session stays alive.
			if sbOut, err := runScriptBlockSession(fmt.Sprintf(`& '%s' -ExpectedHost 'pen2.gate.example.com' 'https://evil.example.com/join#t=tok123'`, escapedScript)); err != nil ||
				!strings.Contains(sbOut, "ERROR: refusing link for evil.example.com") ||
				!strings.Contains(sbOut, "STILL-ALIVE:1") {
				t.Fatalf("case 5c (file invocation error survival) failed: err=%v out=%s", err, sbOut)
			}

			// 6. Host pinning refusal: -ExpectedHost mismatch must abort before downloading.
			out, curlLog, err = runStart(sbHome, nil, "-ExpectedHost", "pen2.gate.example.com", "https://evil.example.com/join#t=tok123")
			if err == nil || !strings.Contains(out, "refusing link for evil.example.com") {
				t.Fatalf("case 6 (host mismatch) should refuse, err=%v out=%s", err, out)
			}
			if strings.TrimSpace(curlLog) != "" {
				t.Fatalf("case 6: curl should not have run on host mismatch, got:\n%s", curlLog)
			}

			// 7. Bad SHA-256 checksum must fail and never execute the downloaded binary.
			badHome := filepath.Join(tmp, shellName+"-badsum")
			_ = os.MkdirAll(badHome, 0o700)
			_ = os.WriteFile(filepath.Join(dlDir, "bad_sums"), []byte("1"), 0o600)
			out, _, err = runStart(badHome, nil, "-ExpectedHost", "pen2.gate.example.com", "https://pen2.gate.example.com/join#t=tok123")
			_ = os.Remove(filepath.Join(dlDir, "bad_sums"))
			if err == nil || !strings.Contains(out, "SHA-256") || strings.Contains(out, "FAKE_HOGMAN_ARGS") {
				t.Fatalf("case 7 (bad SHA-256) should fail without running binary, err=%v out=%s", err, out)
			}
			if _, statErr := os.Stat(filepath.Join(badHome, "hogman.exe")); !os.IsNotExist(statErr) {
				t.Fatalf("case 7: bad binary should not have been installed to %s", filepath.Join(badHome, "hogman.exe"))
			}

			// 8. HTTP / malformed links must be rejected before downloading.
			for _, badLink := range []string{
				"http://pen2.gate.example.com/join#t=abc",
				"https://pen2.gate.example.com/other#t=abc",
				"https://pen2.gate.example.com/join#t=",
				"https://user@pen2.gate.example.com/join#t=abc",
				"t=",
				"k=&for=share",
				"t=abc&for=share",
				"k=abc&extra=1",
				"k=abc;id",
			} {
				out, curlLog, err = runStart(badHome, nil, badLink)
				if err == nil || strings.TrimSpace(curlLog) != "" {
					t.Fatalf("case 8 (bad link %q) should fail without curl, err=%v out=%s curlLog=%s", badLink, err, out, curlLog)
				}
			}

			// 9. Fresh machine + no link -> fails non-interactive.
			homeFresh := filepath.Join(tmp, shellName+"-fresh")
			_ = os.MkdirAll(homeFresh, 0o700)
			out, _, err = runStart(homeFresh, nil)
			if err == nil || !strings.Contains(out, "no terminal to ask for your invite link") {
				t.Fatalf("case 9 (fresh machine) should ask for invite link, err=%v out=%s", err, out)
			}

			// 10. Pen codes: compact c=<code>, bare <pen>/<code> hard-pin, explicit <host>/<code> fail-closed,
			// and full https://<host>/join#c=<code>.
			out, curlLog, err = runStart(homeFresh, nil, "-ExpectedHost", "pen2.gate.example.com", "c=K7M4-O9I2-L3W8")
			if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://pen2.gate.example.com/join#c=k7m4-0912-13w8") {
				t.Fatalf("case 10a (compact c=) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(curlLog, "https://pen2.gate.example.com/join/dl/"+binFile) {
				t.Fatalf("case 10a fetched unexpected host: %s", curlLog)
			}

			out, curlLog, err = runStart(homeFresh, map[string]string{"HOGMAN_GATE_DOMAIN": "evil.example.com"}, "bobo/k7m4-p9x2-q3w8")
			if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://bobo.gate.hogman.network/join#c=k7m4-p9x2-q3w8") {
				t.Fatalf("case 10b (bare pen/code) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(curlLog, "https://bobo.gate.hogman.network/join/dl/"+binFile) {
				t.Fatalf("case 10b must hard-pin to gate.hogman.network, curlLog=%s", curlLog)
			}

			out, curlLog, err = runStart(homeFresh, nil, "-ExpectedHost", "other.gate.hogman.network", "bobo/k7m4-p9x2-q3w8")
			if err == nil || !strings.Contains(out, "refusing link for bobo.gate.hogman.network") || strings.TrimSpace(curlLog) != "" {
				t.Fatalf("case 10c (bare pen/code mismatch) must fail before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
			}

			out, curlLog, err = runStart(homeFresh, nil, "evil.example.com/k7m4-p9x2-q3w8")
			if err == nil || strings.TrimSpace(curlLog) != "" {
				t.Fatalf("case 10d (unpinned explicit host/code) must fail closed before curl, err=%v curlLog=%q out=%s", err, curlLog, out)
			}

			out, curlLog, err = runStart(homeFresh, nil, "-ExpectedHost", "staging.example.com", "staging.example.com/k7m4-p9x2-q3w8")
			if err != nil || !strings.Contains(out, "FAKE_HOGMAN_ARGS:join https://staging.example.com/join#c=k7m4-p9x2-q3w8") {
				t.Fatalf("case 10e (pinned explicit host/code) failed: err=%v out=%s", err, out)
			}
			if !strings.Contains(curlLog, "https://staging.example.com/join/dl/"+binFile) {
				t.Fatalf("case 10e fetched unexpected host: %s", curlLog)
			}

			for _, bad := range []string{
				"c=",
				"c=k7m4-p9x2-q3wu",
				"c=k7m4-p9x2-q3w8&for=share",
				"https://pen2.gate.example.com/join#c=",
				"https://pen2.gate.example.com/join#c=k7m4-p9x2-q3wu",
				"https://pen2.gate.example.com/join#c=k7m4-p9x2-q3w8&for=share",
			} {
				out, curlLog, err = runStart(homeFresh, nil, "-ExpectedHost", "pen2.gate.example.com", bad)
				if err == nil || strings.TrimSpace(curlLog) != "" {
					t.Fatalf("case 10f (bad pen code %q) must fail before curl, err=%v curlLog=%q out=%s", bad, err, curlLog, out)
				}
			}

			// 11. Pinned Ed25519 signature verification: missing/tampered/malleated/wrong-key
			// signatures fail closed before installing hogman.exe, and multi-key rotation works.
			sigHome := filepath.Join(tmp, shellName+"-sig")
			_ = os.MkdirAll(sigHome, 0o700)

			// 11a. Missing .sig fails closed.
			_ = os.WriteFile(filepath.Join(dlDir, "missing_sig"), []byte("1"), 0o600)
			out, _, err = runStart(sigHome, nil, "-ExpectedHost", "pen2.gate.example.com", "t=sigmissing")
			_ = os.Remove(filepath.Join(dlDir, "missing_sig"))
			if err == nil || !strings.Contains(out, "missing release signature") {
				t.Fatalf("case 11a (missing .sig) must fail closed, err=%v out=%s", err, out)
			}
			if _, statErr := os.Stat(filepath.Join(sigHome, "hogman.exe")); !os.IsNotExist(statErr) {
				t.Fatalf("case 11a must not install hogman.exe on missing .sig")
			}

			// 11b. Short, zeroed, flipped-bit, wrong-key, and malleated (S+L) signatures fail closed.
			validSig := ed25519.Sign(testPriv, []byte(sumsBody))
			flippedSig := append([]byte(nil), validSig...)
			flippedSig[10] ^= 0x01
			_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
			wrongKeySig := ed25519.Sign(otherPriv, []byte(sumsBody))

			// Construct a non-canonical S = s + L (where L = 2^252 + 27742317777372353535851937790883648493).
			orderL, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
			sLE := validSig[32:64]
			sBE := make([]byte, 32)
			for i := 0; i < 32; i++ {
				sBE[31-i] = sLE[i]
			}
			sBig := new(big.Int).SetBytes(sBE)
			sBig.Add(sBig, orderL)
			malS := make([]byte, 32)
			malBE := sBig.Bytes()
			for i := 0; i < len(malBE) && i < 32; i++ {
				malS[i] = malBE[len(malBE)-1-i]
			}
			malleatedSig := append(append([]byte(nil), validSig[:32]...), malS...)

			for _, tc := range []struct {
				name string
				sig  []byte
			}{
				{"short_sig", validSig[:63]},
				{"zero_sig", make([]byte, 64)},
				{"flipped_sig", flippedSig},
				{"wrong_key_sig", wrongKeySig},
				{"malleated_s_ge_l", malleatedSig},
			} {
				_ = os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.sig"), tc.sig, 0o600)
				out, _, err = runStart(sigHome, nil, "-ExpectedHost", "pen2.gate.example.com", "t=sigbad")
				if err == nil || !strings.Contains(out, "release signature verification failed") {
					t.Fatalf("case 11b (%s) must fail closed, err=%v out=%s", tc.name, err, out)
				}
				if _, statErr := os.Stat(filepath.Join(sigHome, "hogman.exe")); !os.IsNotExist(statErr) {
					t.Fatalf("case 11b (%s) must not install hogman.exe", tc.name)
				}
			}
			writeSignedSums(sumsBody)

			// 11c. Multi-key rotation keyring accepts signature from 2nd pinned key.
			rotPub, rotPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rotDER, _ := x509.MarshalPKIXPublicKey(rotPub)
			rotPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rotDER})))
			multiScript := filepath.Join(tmp, shellName+"-start-multi.ps1")
			multiSrc := strings.Replace(normalizedOrig, pinnedDecl, "$HogmanReleaseEd25519PubKeysPEM = @'\n"+testPubPEM+"\n"+rotPEM+"\n'@", 1)
			if err := os.WriteFile(multiScript, []byte(multiSrc), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(dlDir, "SHA256SUMS.sig"), ed25519.Sign(rotPriv, []byte(sumsBody)), 0o600)
			multiArgs := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", multiScript, "-ExpectedHost", "pen2.gate.example.com", "t=rotok"}
			cmdMulti := exec.Command(shellExe, multiArgs...)
			cmdMulti.Stdin = strings.NewReader("")
			cmdMulti.Env = mergeEnv(os.Environ(), map[string]string{
				"USERPROFILE": sigHome,
				"HOME":        sigHome,
				"APPDATA":     filepath.Join(sigHome, "AppData", "Roaming"),
				"TEMP":        filepath.Join(sigHome, "Temp"),
				"TMP":         filepath.Join(sigHome, "Temp"),
				"PATH":        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"FAKE_DL_DIR": dlDir,
			}, dropForShell...)
			_ = os.MkdirAll(filepath.Join(sigHome, "AppData", "Roaming"), 0o700)
			_ = os.MkdirAll(filepath.Join(sigHome, "Temp"), 0o700)
			if multiOut, merr := cmdMulti.CombinedOutput(); merr != nil || !strings.Contains(string(multiOut), "release signature matches pinned key") {
				t.Fatalf("case 11c (multi-key rotation) failed: err=%v out=%s", merr, string(multiOut))
			}
			writeSignedSums(sumsBody)

			// 11d. Direct RFC 8032 Test Vectors 1-3 check on compiled HogmanStartEd25519V1.
			rfcCmd := `$s = [System.IO.File]::ReadAllText('` + escapedScript + `')
$null = & ([scriptblock]::Create($s)) -ExpectedHost 'pen2.gate.example.com' 'https://pen2.gate.example.com/join#t=init'
function FromHex([string]$h) {
  if ([string]::IsNullOrEmpty($h)) { return ,(New-Object byte[] 0) }
  $b = New-Object byte[] ($h.Length / 2)
  for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) }
  return ,$b
}
$v1 = [HogmanStartEd25519V1]::Verify((FromHex 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), (FromHex ''), (FromHex 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'))
$v2 = [HogmanStartEd25519V1]::Verify((FromHex '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'), (FromHex '72'), (FromHex '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'))
$v3 = [HogmanStartEd25519V1]::Verify((FromHex 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'), (FromHex 'af82'), (FromHex '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'))
if (-not ($v1 -and $v2 -and $v3)) { throw "RFC 8032 vector failed: $v1 $v2 $v3" }
[Console]::Out.WriteLine("RFC8032-OK")`
			cmdRFC := exec.Command(shellExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", rfcCmd)
			cmdRFC.Stdin = strings.NewReader("")
			cmdRFC.Env = mergeEnv(os.Environ(), map[string]string{
				"USERPROFILE": sigHome,
				"HOME":        sigHome,
				"APPDATA":     filepath.Join(sigHome, "AppData", "Roaming"),
				"TEMP":        filepath.Join(sigHome, "Temp"),
				"TMP":         filepath.Join(sigHome, "Temp"),
				"PATH":        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"FAKE_DL_DIR": dlDir,
			}, dropForShell...)
			if rfcOut, rerr := cmdRFC.CombinedOutput(); rerr != nil || !strings.Contains(string(rfcOut), "RFC8032-OK") {
				t.Fatalf("case 11d (RFC 8032 test vectors) failed: err=%v out=%s", rerr, string(rfcOut))
			}

			// 12. Redirect host pinning: allowed GitHub asset hosts succeed; third-party/HTTP redirects fail closed.
			redirHome := filepath.Join(tmp, shellName+"-redir")
			_ = os.MkdirAll(redirHome, 0o700)
			out, curlLog, err = runStart(redirHome, map[string]string{
				"FAKE_REDIRECT_BASE": "https://objects.githubusercontent.com/release",
			}, "-InstallOnly")
			if err != nil || !strings.Contains(curlLog, "https://objects.githubusercontent.com/release/hogman-SHA256SUMS") {
				t.Fatalf("case 12a (allowed GitHub asset redirect) failed: err=%v out=%s curlLog=%s", err, out, curlLog)
			}
			out, _, err = runStart(redirHome, map[string]string{
				"FAKE_REDIRECT_BASE": "https://evil.example.com/release",
			}, "-InstallOnly")
			if err == nil || !strings.Contains(out, "refusing redirect to untrusted host evil.example.com") {
				t.Fatalf("case 12b (third-party redirect) must fail closed, err=%v out=%s", err, out)
			}
			out, _, err = runStart(redirHome, map[string]string{
				"FAKE_REDIRECT_BASE": "http://objects.githubusercontent.com/release",
			}, "-InstallOnly")
			if err == nil || !strings.Contains(out, "refusing non-HTTPS or credentialed redirect target") {
				t.Fatalf("case 12c (HTTP downgrade redirect) must fail closed, err=%v out=%s", err, out)
			}
			out, _, err = runStart(redirHome, map[string]string{
				"FAKE_REDIRECT_BASE": "https://objects.githubusercontent.com:8443/release",
			}, "-InstallOnly")
			if err == nil || !strings.Contains(out, "refusing redirect to non-default port 8443") {
				t.Fatalf("case 12d (non-default port redirect) must fail closed, err=%v out=%s", err, out)
			}
		})
	}
}
