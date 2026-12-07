package platform

import (
	"runtime"
	"testing"
	"time"
)

func TestIsSafeOpenURL(t *testing.T) {
	good := []string{
		"http://127.0.0.1:18080/open",
		"https://home.cabin.pens.example.com/",
		"https://example.com/path?a=1#frag",
	}
	for _, u := range good {
		if !isSafeOpenURL(u) {
			t.Errorf("isSafeOpenURL(%q) = false, want true", u)
		}
	}

	bad := []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"smb://attacker/share",
		"ftp://example.com/a",
		"https://",
		"http://127.0.0.1:18080/open\nfoo",
		"http://127.0.0.1:18080/open\x00bar",
		"http://127.0.0.1:18080/\x1b[31m",
	}
	for _, u := range bad {
		if isSafeOpenURL(u) {
			t.Errorf("isSafeOpenURL(%q) = true, want false", u)
		}
	}
}

func TestParseWindowsRunAgentDir(t *testing.T) {
	agentCmd, err := RenderWindowsRunCommand(`C:\Users\Alice\AppData\Roaming\hogman\bin\hogman.exe`, "agent", `C:\Users\Alice\AppData\Roaming\hogman\north.pens.example.com`)
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseWindowsRunAgentDir(agentCmd); got != `C:\Users\Alice\AppData\Roaming\hogman\north.pens.example.com` {
		t.Fatalf("ParseWindowsRunAgentDir(agent) = %q", got)
	}

	shareCmd, err := RenderWindowsRunCommand(`C:\Program Files\Hogman\hogman.exe`, "share", `C:\Users\My User\hogman-shares\north\blog`)
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseWindowsRunAgentDir(shareCmd); got != `C:\Users\My User\hogman-shares\north\blog` {
		t.Fatalf("ParseWindowsRunAgentDir(share) = %q", got)
	}

	legacy := `"C:\hogman\hogman-join.exe" agent "C:\Users\Bob\hogman\pen.example"`
	if got := ParseWindowsRunAgentDir(legacy); got != `C:\Users\Bob\hogman\pen.example` {
		t.Fatalf("ParseWindowsRunAgentDir(legacy) = %q", got)
	}
}

func TestRunRespectsTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sleep test")
	}
	orig := runCommandTimeout
	runCommandTimeout = 100 * time.Millisecond
	t.Cleanup(func() { runCommandTimeout = orig })

	start := time.Now()
	_, err := Run("/bin/sleep", "5")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from Run(/bin/sleep 5)")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Run took %v, expected bounded timeout near 100ms", elapsed)
	}
}
