package platform

import (
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestSystemdQuoteAndSingleLine(t *testing.T) {
	t.Parallel()
	quoted := systemdQuote("/tmp/foo%h/$HOME/bar\nExecStart=/evil\r")
	if strings.ContainsAny(quoted, "\r\n") {
		t.Fatalf("systemdQuote left newline: %q", quoted)
	}
	if !strings.Contains(quoted, "%%h") {
		t.Fatalf("systemdQuote did not escape %%: %q", quoted)
	}
	if !strings.Contains(quoted, "$$HOME") {
		t.Fatalf("systemdQuote did not escape $: %q", quoted)
	}

	line := systemdSingleLine("line1\nExecStart=/bin/evil\rline2")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("systemdSingleLine retained newline: %q", line)
	}
}

func TestRenderWindowsRunCommand(t *testing.T) {
	t.Parallel()
	if got := WindowsRunValueName("acme.pens.example.com"); got != "Hogman.acme.pens.example.com" {
		t.Fatalf("WindowsRunValueName = %q", got)
	}
	sc := &state.ShareConfig{Name: "blog", Zone: "acme.pens.example.com"}
	if got := WindowsShareRunValueName(sc); got != "Hogman.share.blog.acme.pens.example.com" {
		t.Fatalf("WindowsShareRunValueName = %q", got)
	}

	got, err := RenderWindowsRunCommand(
		`C:\Users\Jane Doe\AppData\Roaming\hogman\bin\hogman.exe`,
		"agent",
		`C:\Users\Jane Doe\AppData\Roaming\hogman\pens\acme.pens.example.com`,
	)
	if err != nil {
		t.Fatalf("RenderWindowsRunCommand(agent): %v", err)
	}
	want := `"C:\Users\Jane Doe\AppData\Roaming\hogman\bin\hogman.exe" __start-detached agent "C:\Users\Jane Doe\AppData\Roaming\hogman\pens\acme.pens.example.com"`
	if got != want {
		t.Fatalf("RenderWindowsRunCommand(agent) = %q, want %q", got, want)
	}

	// Trailing backslash before closing quote must be doubled for CommandLineToArgvW.
	gotTrail, err := RenderWindowsRunCommand(`C:\hogman\hogman.exe`, "share", `C:\shares\blog\`)
	if err != nil {
		t.Fatalf("RenderWindowsRunCommand(trailing backslash): %v", err)
	}
	wantTrail := `"C:\hogman\hogman.exe" __start-detached share "C:\shares\blog\\"`
	if gotTrail != wantTrail {
		t.Fatalf("RenderWindowsRunCommand(trailing backslash) = %q, want %q", gotTrail, wantTrail)
	}

	for _, bad := range []struct {
		bin, kind, dir string
	}{
		{`C:\hogman.exe`, "evil", `C:\dir`},
		{`C:\hogman.exe`, "", `C:\dir`},
		{"", "agent", `C:\dir`},
		{`C:\hogman.exe`, "agent", ""},
		{`C:\hogman"evil.exe`, "agent", `C:\dir`},
		{`C:\hogman.exe`, "agent", "C:\\dir\ncalc.exe"},
		{`C:\hogman.exe`, "agent", "C:\\dir\rcalc.exe"},
		{`C:\hogman.exe`, "agent", "C:\\dir\x00evil"},
	} {
		if cmd, err := RenderWindowsRunCommand(bad.bin, bad.kind, bad.dir); err == nil {
			t.Errorf("RenderWindowsRunCommand(%q, %q, %q) unexpectedly succeeded: %q", bad.bin, bad.kind, bad.dir, cmd)
		}
	}

	gotHostd, err := RenderWindowsRunCommand(`C:\hogman\hogman.exe`, "hostd", `C:\hogman-hosts`)
	if err != nil {
		t.Fatalf("RenderWindowsRunCommand(hostd): %v", err)
	}
	wantHostd := `"C:\hogman\hogman.exe" __start-detached hostd "C:\hogman-hosts"`
	if gotHostd != wantHostd {
		t.Fatalf("RenderWindowsRunCommand(hostd) = %q, want %q", gotHostd, wantHostd)
	}
}

func TestRenderHostdSystemdUnit(t *testing.T) {
	t.Parallel()

	unit, err := RenderHostdSystemdUnit("hogman-svc", "/usr/local/bin/hogman", "/var/lib/hogman-hosts")
	if err != nil {
		t.Fatalf("RenderHostdSystemdUnit: %v", err)
	}
	for _, want := range []string{
		"User=hogman-svc",
		"UMask=0077",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		`ReadWritePaths="/var/lib/hogman-hosts"`,
		"PrivateTmp=yes",
		`ExecStart="/usr/local/bin/hogman" __hostd-run "/var/lib/hogman-hosts"`,
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("RenderHostdSystemdUnit missing %q:\n%s", want, unit)
		}
	}
	if got := ParseSystemdUnitAgentDir(unit); got != "/var/lib/hogman-hosts" {
		t.Errorf("ParseSystemdUnitAgentDir(system unit) = %q, want /var/lib/hogman-hosts", got)
	}

	// Empty, root, "0", or invalid/newline usernames fall back to dedicated non-root "hogman".
	for _, badUser := range []string{"", "  ", "root", "0", "alice\nUser=root", "bob smith", "BAD"} {
		u, uerr := RenderHostdSystemdUnit(badUser, "/usr/bin/hogman", "/var/lib/hogman-hosts")
		if uerr != nil {
			t.Fatalf("RenderHostdSystemdUnit(%q): %v", badUser, uerr)
		}
		if !strings.Contains(u, "User=hogman\n") {
			t.Errorf("RenderHostdSystemdUnit(%q) did not fall back to User=hogman:\n%s", badUser, u)
		}
		if strings.Contains(u, "User=root") {
			t.Errorf("RenderHostdSystemdUnit(%q) allowed User=root:\n%s", badUser, u)
		}
	}

	// Empty, relative, root "/", or control-char/directive-injection paths fail closed.
	for _, bad := range []struct {
		bin, hosts string
	}{
		{"", "/var/lib/hogman-hosts"},
		{"bin/hogman", "/var/lib/hogman-hosts"},
		{"/", "/var/lib/hogman-hosts"},
		{"/usr/bin/hogman", ""},
		{"/usr/bin/hogman", "relative/hogman-hosts"},
		{"/usr/bin/hogman", "/"},
		{"/opt/bin/hogman\nExecStart=/bin/evil", "/var/lib/hogman-hosts"},
		{"/opt/bin/hogman", "/var/lib/hogman\nReadWritePaths=/etc"},
		{"/opt/bin/hogman", "/var/lib/hogman\x00evil"},
	} {
		if u, uerr := RenderHostdSystemdUnit("hogman", bad.bin, bad.hosts); uerr == nil {
			t.Errorf("RenderHostdSystemdUnit(%q, %q) unexpectedly succeeded:\n%s", bad.bin, bad.hosts, u)
		}
	}

	// Systemd specifiers (% and $) in absolute paths must be escaped in both ReadWritePaths and ExecStart.
	specUnit, err := RenderHostdSystemdUnit("hogman", "/opt/bin/hogman", "/var/lib/hogman%h/$HOME")
	if err != nil {
		t.Fatalf("RenderHostdSystemdUnit(specifiers): %v", err)
	}
	if !strings.Contains(specUnit, "%%h") || !strings.Contains(specUnit, "$$HOME") {
		t.Fatalf("systemd specifiers not escaped in RenderHostdSystemdUnit:\n%s", specUnit)
	}

	// User-session systemd unit and LaunchAgent plist point at __hostd-run cleanly.
	userUnit := RenderHostdUserSystemdUnit("/opt/hogman/hogman", "/home/alice/.config/hogman-hosts")
	if !strings.Contains(userUnit, "UMask=0077") || ParseSystemdUnitAgentDir(userUnit) != "/home/alice/.config/hogman-hosts" {
		t.Fatalf("unexpected RenderHostdUserSystemdUnit:\n%s", userUnit)
	}
	plist, err := RenderHostdLaunchPlist("/opt/hogman/hogman", "/tmp/hogman state/hogman-hosts")
	if err != nil {
		t.Fatalf("RenderHostdLaunchPlist: %v", err)
	}
	if ParseLaunchPlistAgentDir(plist) != "/tmp/hogman state/hogman-hosts" {
		t.Fatalf("ParseLaunchPlistAgentDir(hostd) = %q", ParseLaunchPlistAgentDir(plist))
	}
}
