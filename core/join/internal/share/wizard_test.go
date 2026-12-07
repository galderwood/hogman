package share

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/ui"
)

func fakeWizardUI(answers ...string) (*ui.UI, *bytes.Buffer, *bytes.Buffer) {
	var out, errBuf bytes.Buffer
	idx := 0
	u := &ui.UI{
		Out:          &out,
		Err:          &errBuf,
		IsTerminalFn: func() bool { return true },
		AskFn: func(string) string {
			if idx >= len(answers) {
				return ""
			}
			ans := answers[idx]
			idx++
			return ans
		},
	}
	return u, &out, &errBuf
}

func TestExpandHomePathAndParseTargetTilde(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no user home dir")
	}
	got, err := ExpandHomePath("~")
	if err != nil || got != home {
		t.Fatalf("ExpandHomePath(~) = (%q, %v), want %q", got, err, home)
	}
	got, err = ExpandHomePath("~/sub/dir")
	if err != nil || got != filepath.Join(home, "sub", "dir") {
		t.Fatalf("ExpandHomePath(~/sub/dir) = (%q, %v)", got, err)
	}
	// Non-tilde paths remain untouched.
	got, err = ExpandHomePath("./local")
	if err != nil || got != "./local" {
		t.Fatalf("ExpandHomePath(./local) = (%q, %v)", got, err)
	}
}

func TestDiscoverPortsAndExcludeProxyPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	candidates := []DiscoveredPort{
		{Port: port, Label: "Test app", SuggestedName: "testapp"},
	}
	found := discoverPortsOn([]string{"127.0.0.1", "::1"}, candidates, nil, 150*time.Millisecond)
	if len(found) != 1 || found[0].Port != port {
		t.Fatalf("discoverPortsOn = %+v, want port %d", found, port)
	}

	// Excluding Hogman's own proxy port suppresses it.
	excl := HogmanProxyPorts([]PenConn{{Zone: "bobo.pens.example.com", Proxy: "http://127.0.0.1:" + ln.Addr().(*net.TCPAddr).String()[len("127.0.0.1:"):]}})
	if !excl[port] {
		t.Fatalf("HogmanProxyPorts did not extract port %d: %+v", port, excl)
	}
	found = discoverPortsOn([]string{"127.0.0.1", "::1"}, candidates, excl, 150*time.Millisecond)
	if len(found) != 0 {
		t.Fatalf("excluded port should not be returned, got %+v", found)
	}

	// IPv6 loopback-only servers (e.g. Vite/Node bound to ::1) are discovered with
	// Host="::1" and produce an explicit http://[::1]:<port> target accepted by ParseTarget.
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		port6 := ln6.Addr().(*net.TCPAddr).Port
		found6 := discoverPortsOn([]string{"127.0.0.1", "::1"}, []DiscoveredPort{
			{Port: port6, Label: "IPv6 app", SuggestedName: "app"},
		}, nil, 150*time.Millisecond)
		if len(found6) != 1 || found6[0].Port != port6 || found6[0].Host != "::1" {
			t.Fatalf("discoverPortsOn IPv6 [::1] = %+v, want port %d on ::1", found6, port6)
		}
		wantTarget := "http://[::1]:" + ln6.Addr().(*net.TCPAddr).String()[len("[::1]:"):]
		if gotTarget := found6[0].Target(); gotTarget != wantTarget {
			t.Fatalf("IPv6 Target() = %q, want %q", gotTarget, wantTarget)
		}
		parsedTarget, isFolder, err := ParseTarget(found6[0].Target())
		if err != nil || isFolder || parsedTarget != wantTarget {
			t.Fatalf("ParseTarget(%q) = (%q, %v, %v)", found6[0].Target(), parsedTarget, isFolder, err)
		}

		// End-to-end through RunWizard: selecting an IPv6-only port returns http://[::1]:<port>.
		u6, _, _ := fakeWizardUI("1", "", "")
		res6, err := RunWizard(StartOptions{}, u6, &WizardDeps{
			ListPens:      func() []PenConn { return []PenConn{{Zone: "bobo.pens.example.com"}} },
			DiscoverPorts: func(map[int]bool) []DiscoveredPort { return found6 },
		})
		if err != nil {
			t.Fatalf("RunWizard IPv6-only port failed: %v", err)
		}
		if res6.Target != wantTarget {
			t.Fatalf("RunWizard IPv6-only Target = %q, want %q", res6.Target, wantTarget)
		}
	}

	// Admin/unauthenticated host-control ports must not appear in commonWebPorts.
	blocked := map[int]bool{9443: true, 8384: true, 11434: true, 8888: true, 9090: true, 5678: true, 7860: true}
	for _, p := range commonWebPorts {
		if blocked[p.Port] {
			t.Fatalf("commonWebPorts must not suggest risky admin/unauth port %d (%s)", p.Port, p.Label)
		}
	}
}

func TestRunWizardSinglePenDiscoveredPort(t *testing.T) {
	u, _, _ := fakeWizardUI(
		"1",          // choose Plex port 32400
		"",           // accept suggested name "plex"
		"Media room", // description
	)
	deps := &WizardDeps{
		ListPens: func() []PenConn {
			return []PenConn{{Zone: "bobo.pens.example.com", Proxy: "http://127.0.0.1:18430"}}
		},
		DiscoverPorts: func(map[int]bool) []DiscoveredPort {
			return []DiscoveredPort{{Port: 32400, Label: "Plex Media Server", SuggestedName: "plex"}}
		},
	}
	res, err := RunWizard(StartOptions{}, u, deps)
	if err != nil {
		t.Fatalf("RunWizard failed: %v", err)
	}
	if res.Pen != "bobo.pens.example.com" || res.Target != "32400" || res.Name != "plex" || res.PrivateName || res.Note != "Media room" || !res.NoteSet || res.RawLink != "" {
		t.Fatalf("unexpected wizard result: %+v", res)
	}
}

func TestRunWizardFolderRetriesReservedNameAndSupportsPrivateName(t *testing.T) {
	dir := t.TempDir()
	photosDir := filepath.Join(dir, "Summer Photos")
	if err := os.MkdirAll(photosDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Case A: custom folder + reserved name retry + valid name + skip note.
	u, _, errBuf := fakeWizardUI(
		photosDir, // direct folder target
		"home",    // reserved -> rejected
		"photos",  // valid
		"",        // skip note
	)
	deps := &WizardDeps{
		ListPens:      func() []PenConn { return []PenConn{{Zone: "bobo.pens.example.com"}} },
		DiscoverPorts: func(map[int]bool) []DiscoveredPort { return nil },
	}
	res, err := RunWizard(StartOptions{}, u, deps)
	if err != nil {
		t.Fatalf("RunWizard folder case failed: %v", err)
	}
	if res.Name != "photos" || res.Target != photosDir || res.NoteSet {
		t.Fatalf("unexpected folder result: %+v", res)
	}
	if !strings.Contains(errBuf.String(), "reserved") {
		t.Fatalf("expected reserved-name hint in stderr, got: %s", errBuf.String())
	}

	// Case B: typing "private" switches to --private-name and validates >140 note without truncation.
	u2, _, errBuf2 := fakeWizardUI(
		"8080",
		"private",
		strings.Repeat("x", 141), // rejected without truncation
		"Secret label",
	)
	res2, err := RunWizard(StartOptions{}, u2, deps)
	if err != nil {
		t.Fatalf("RunWizard private case failed: %v", err)
	}
	if !res2.PrivateName || res2.Name != "" || res2.Target != "8080" || res2.Note != "Secret label" || !res2.NoteSet {
		t.Fatalf("unexpected private result: %+v", res2)
	}
	if !strings.Contains(errBuf2.String(), "140 characters or fewer") {
		t.Fatalf("expected >140 note rejection in stderr, got: %s", errBuf2.String())
	}
}

func TestRunWizardUnjoinedMachinePromptsForShareLink(t *testing.T) {
	u, _, errBuf := fakeWizardUI(
		"https://bobo.gate.example.com/join#t=invite123",          // rejected: invite link
		"https://bobo.gate.example.com/join#k=hskey123&for=share", // accepted: share link
		"8080",
		"blog",
		"",
	)
	deps := &WizardDeps{
		ListPens:      func() []PenConn { return nil },
		DiscoverPorts: func(map[int]bool) []DiscoveredPort { return nil },
	}
	res, err := RunWizard(StartOptions{}, u, deps)
	if err != nil {
		t.Fatalf("RunWizard unjoined failed: %v", err)
	}
	if res.RawLink != "https://bobo.gate.example.com/join#k=hskey123&for=share" || res.Name != "blog" || res.Target != "8080" {
		t.Fatalf("unexpected unjoined result: %+v", res)
	}
	if !strings.Contains(errBuf.String(), "personal join/invite link") {
		t.Fatalf("expected invite-link rejection hint, got: %s", errBuf.String())
	}
}

func TestRunWizardNonTerminalReturnsUsageError(t *testing.T) {
	u := &ui.UI{IsTerminalFn: func() bool { return false }}
	_, err := RunWizard(StartOptions{}, u, nil)
	if err == nil || !strings.Contains(err.Error(), "usage: hogman share") {
		t.Fatalf("non-TTY RunWizard err = %v, want usage error", err)
	}
}

func TestSuggestShareNameNeverTruncatesLongFolderNames(t *testing.T) {
	longName := filepath.Join(t.TempDir(), strings.Repeat("a", 64))
	if got := suggestShareName(longName, true, ""); got != "" {
		t.Fatalf("suggestShareName truncated >63 char folder name to %q", got)
	}
	shortName := filepath.Join(t.TempDir(), "Family Photos 2026")
	if got := suggestShareName(shortName, true, ""); got != "family-photos-2026" {
		t.Fatalf("suggestShareName(Family Photos 2026) = %q, want family-photos-2026", got)
	}
}
