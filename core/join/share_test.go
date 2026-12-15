package main

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestShareTarget(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		in, want string
		folder   bool
		ok       bool
	}{
		{"3000", "http://127.0.0.1:3000", false, true},
		{"0", "", false, false},
		{"70000", "", false, false},
		{"http://localhost:8080/", "http://localhost:8080", false, true},
		{dir, dir, true, true},
		{dir + "/nope", "", false, false},
	}
	for _, c := range cases {
		got, folder, err := share.ParseTarget(c.in)
		if (err == nil) != c.ok || got != c.want || folder != c.folder {
			t.Errorf("ParseTarget(%q) = %q, %v, %v; want %q, %v, ok=%v", c.in, got, folder, err, c.want, c.folder, c.ok)
		}
	}
	f := dir + "/file"
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if _, _, err := share.ParseTarget(f); err == nil {
		t.Errorf("a file should not be shareable as a folder")
	}
}

func TestShareNames(t *testing.T) {
	for _, n := range []string{"blog", "my-notes", "a.blog", "x1"} {
		if !share.NameRE.MatchString(n) {
			t.Errorf("%q should be a valid share name", n)
		}
	}
	for _, n := range []string{"", "-x", "Blog", "a_b", "x.", "a b"} {
		if share.NameRE.MatchString(n) {
			t.Errorf("%q should not be a valid share name", n)
		}
	}
}

func TestShareFolderStaysInside(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	_ = os.WriteFile(secret, []byte("do not serve"), 0o600)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("hello"), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "leak")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	h, done, err := share.NewHandler(&state.ShareConfig{Name: "x", Zone: "z.hogman", Target: dir, Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code, rec.Body.String()
	}
	if code, body := get("/"); code != 200 || !strings.Contains(body, "hello") {
		t.Fatalf("index: %d %q", code, body)
	}
	if code, body := get("/leak"); code == 200 || strings.Contains(body, "do not serve") {
		t.Fatalf("a symlink out of the folder was followed: %d %q", code, body)
	}
}

func TestShareNoteResolutionAndFlags(t *testing.T) {
	pen := &hostd.PenSummary{
		Zone: "alpha.pens.example.com",
		Shares: []hostd.ShareSpec{
			{Name: "notes", FQDN: "notes.alpha.pens.example.com", Note: "saved description"},
			{Name: "k7p3m9x2q4v8", FQDN: "k7p3m9x2q4v8.alpha.pens.example.com", Private: true, Note: "private desc"},
		},
	}
	if got := existingShareNote(pen, hostd.ShareSpec{Name: "notes"}); got != "saved description" {
		t.Fatalf("existingShareNote(named) = %q, want saved description", got)
	}
	if got := existingShareNote(pen, hostd.ShareSpec{Private: true}); got != "private desc" {
		t.Fatalf("existingShareNote(private) = %q, want private desc", got)
	}
	if got := existingShareNote(pen, hostd.ShareSpec{Name: "other"}); got != "" {
		t.Fatalf("existingShareNote(other) = %q, want empty", got)
	}

	// Flag parser tracks --note presence regardless of argument order.
	cases := []struct {
		args    []string
		wantPos []string
		note    string
		noteSet bool
		idHdrs  bool
	}{
		{[]string{"share", "notes", "./dir"}, []string{"notes", "./dir"}, "", false, false},
		{[]string{"share", "notes", "./dir", "--note", "Summer trip", "--identity-headers"}, []string{"notes", "./dir"}, "Summer trip", true, true},
		{[]string{"share", "--note", "", "notes", "./dir"}, []string{"notes", "./dir"}, "", true, false},
	}
	for _, tc := range cases {
		var gotName, gotTarget string
		var gotO options
		rc := runCLI(tc.args, cliHandlers{
			shareStart: func(_ context.Context, name, target string, o options) error {
				gotName, gotTarget, gotO = name, target, o
				return nil
			},
		})
		if rc != 0 {
			t.Fatalf("runCLI(%v) rc=%d", tc.args, rc)
		}
		if gotName != tc.wantPos[0] || gotTarget != tc.wantPos[1] || gotO.note != tc.note || gotO.noteSet != tc.noteSet || gotO.identityHeaders != tc.idHdrs {
			t.Fatalf("runCLI(%v) = (%q,%q) note:%q noteSet:%v idHdrs:%v", tc.args, gotName, gotTarget, gotO.note, gotO.noteSet, gotO.identityHeaders)
		}
	}
}

func TestShareTargetLocalAndLANPolicy(t *testing.T) {
	allowed := []string{
		"3000",
		"http://localhost:8080/",
		"https://localhost:8443/app",
		"http://127.0.0.1:8080",
		"http://[::1]:8080/",
		"http://192.168.1.40",
		"http://10.0.0.5:8080",
		"http://172.16.4.10:9000",
		"http://[fd12:3456:789a::1]:8080",
		"http://cooler-1.local:8080",
	}
	for _, in := range allowed {
		if _, folder, err := share.ParseTarget(in); err != nil || folder {
			t.Errorf("ParseTarget(%q) = folder=%v, err=%v; want allowed URL target", in, folder, err)
		}
	}

	rejected := []string{
		"http://169.254.10.20:8080",
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.170.2/v2/credentials",
		"http://169.254.170.23/v1/credentials",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://[fd00:ec2::1]/",
		"http://[fd7a:115c:a1e0::1]:8080/",
		"http://100.100.100.200/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://93.184.216.34/",
		"https://1.1.1.1/",
		"http://[2606:2800:220:1:248:1893:25c8:1946]/",
		"http://0.0.0.0:8080",
		"http://[::]:8080",
		"http://[::1%25en0]:8080",
	}
	for _, in := range rejected {
		if got, _, err := share.ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) succeeded (%q); want rejection", in, got)
		}
	}

	// LAN target must also be accepted by NewHandler (LAN bridging).
	if _, _, err := share.NewHandler(&state.ShareConfig{Name: "cooler-1", Zone: "z.hogman", Target: "http://192.168.1.40"}); err != nil {
		t.Errorf("NewHandler rejected valid LAN target: %v", err)
	}
	// Public and metadata IPs persisted in config must be rejected by NewHandler.
	for _, bad := range []string{"http://93.184.216.34:80", "http://169.254.169.254", "http://metadata.google.internal"} {
		if _, _, err := share.NewHandler(&state.ShareConfig{Name: "x", Zone: "z.hogman", Target: bad}); err == nil {
			t.Errorf("NewHandler(Target=%q) succeeded; want error", bad)
		}
	}
}

func TestLocalOrLANDialContext(t *testing.T) {
	// 1. Metadata IP literal is denied without dialing.
	dialed := ""
	dialFn := share.LocalOrLANDialContext(
		func(context.Context, string) ([]net.IPAddr, error) {
			t.Fatal("lookup should not run for IP literal")
			return nil, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("unexpected dial")
		},
	)
	if _, err := dialFn(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatal("expected metadata IP dial to fail")
	}
	if _, err := dialFn(context.Background(), "tcp", "93.184.216.34:443"); err == nil {
		t.Fatal("expected public IP dial to fail")
	}
	if dialed != "" {
		t.Fatalf("dial should not have been called for blocked IPs, got %q", dialed)
	}

	// 2. Hostname that resolves to a public IP is denied.
	dialFn = share.LocalOrLANDialContext(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("unexpected dial")
		},
	)
	if _, err := dialFn(context.Background(), "tcp", "example.com:443"); err == nil {
		t.Fatal("expected hostname resolving to public IP to fail")
	}

	// 3. Hostname that resolves to a cloud metadata IP is denied.
	dialFn = share.LocalOrLANDialContext(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("unexpected dial")
		},
	)
	if _, err := dialFn(context.Background(), "tcp", "cooler.local:80"); err == nil {
		t.Fatal("expected hostname resolving to metadata IP to fail")
	}
	if dialed != "" {
		t.Fatalf("dial should not have been called for blocked resolutions, got %q", dialed)
	}

	// 4. LAN IP literal (RFC 1918) is allowed and dialed directly.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	dialFn = share.LocalOrLANDialContext(
		func(context.Context, string) ([]net.IPAddr, error) {
			t.Fatal("lookup should not run for IP literal")
			return nil, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return c1, nil
		},
	)
	conn, err := dialFn(context.Background(), "tcp", "192.168.1.40:80")
	if err != nil {
		t.Fatalf("expected RFC 1918 LAN dial to succeed, got %v", err)
	}
	if conn != c1 || dialed != "192.168.1.40:80" {
		t.Fatalf("dialed=%q want 192.168.1.40:80", dialed)
	}

	// 5. Hostname resolving to loopback or LAN IP is allowed and dialed by literal IP.
	dialed = ""
	dialFn = share.LocalOrLANDialContext(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("10.0.1.25")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return c1, nil
		},
	)
	if _, err := dialFn(context.Background(), "tcp", "cooler-1.local:8080"); err != nil || dialed != "10.0.1.25:8080" {
		t.Fatalf("LAN hostname dial = (%q, %v), want 10.0.1.25:8080", dialed, err)
	}
}

func TestShareCertLogNotice(t *testing.T) {
	got := share.FormatCertLogNotice("blog.alpha.pens.example.com")
	if !strings.Contains(got, "blog.alpha.pens.example.com") || !strings.Contains(got, "certificate logs") || strings.Contains(got, "Certificate Transparency") {
		t.Fatalf("unexpected share cert log notice: %q", got)
	}
	if !strings.Contains(share.Usage, "certificate logs") {
		t.Fatalf("share.Usage missing certificate logs warning")
	}
}
