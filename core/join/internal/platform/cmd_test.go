package platform

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestRedactCommandArgsLaunchTokensAndAuthKey(t *testing.T) {
	t.Parallel()

	in := []string{
		"--authkey", "tskey-auth-secret-123",
		"--authkey=tskey-auth-inline-456",
		"http://127.0.0.1:54321/#t=super-secret-launch-token",
		"http://127.0.0.1:54321/ui#opaque-fragment",
		"http://[::1]:54321/#t=v6-token",
		"https://localhost:8443/app#frag-secret",
		"https://console.example.test/#t=remote-token",
		"https://home.cabin.pens.example.com/",
		"file:///tmp/hogman-ui-123/launch.html",
	}
	got := RedactCommandArgs(in)
	want := []string{
		"--authkey", "[redacted]",
		"--authkey=[redacted]",
		"http://127.0.0.1:54321/#t=[redacted]",
		"http://127.0.0.1:54321/ui#[redacted]",
		"http://[::1]:54321/#t=[redacted]",
		"https://localhost:8443/app#[redacted]",
		"https://console.example.test/#t=[redacted]",
		"https://home.cabin.pens.example.com/",
		"file:///tmp/hogman-ui-123/launch.html",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RedactCommandArgs =\n  %#v\nwant:\n  %#v", got, want)
	}
	joined := strings.Join(got, " ")
	for _, secret := range []string{"secret-123", "inline-456", "super-secret-launch-token", "opaque-fragment", "v6-token", "frag-secret", "remote-token"} {
		if strings.Contains(joined, secret) {
			t.Errorf("RedactCommandArgs leaked %q in %q", secret, joined)
		}
	}
}

func TestLocalHTMLPathFromFileURL(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	goodPath := filepath.Join(dir, "launch.html")
	if err := os.WriteFile(goodPath, []byte("<!doctype html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	toFileURL := func(p string) string {
		slash := filepath.ToSlash(p)
		if !strings.HasPrefix(slash, "/") {
			slash = "/" + slash
		}
		return (&url.URL{Scheme: "file", Path: slash}).String()
	}

	got, ok := localHTMLPathFromFileURL(toFileURL(goodPath))
	if !ok || got != goodPath {
		t.Fatalf("localHTMLPathFromFileURL(good) = (%q, %v), want (%q, true)", got, ok, goodPath)
	}

	// Non-HTML, missing, remote host, fragment, query, and control-char URLs must fail closed.
	txtPath := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(txtPath, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	badURLs := []string{
		"",
		"http://127.0.0.1:8080/launch.html",
		"file://evil.example/share/launch.html",
		"file:///etc/passwd",
		toFileURL(txtPath),
		toFileURL(filepath.Join(dir, "missing.html")),
		toFileURL(goodPath) + "#t=secret",
		toFileURL(goodPath) + "?x=1",
		toFileURL(goodPath) + "\nfoo",
	}
	for _, bad := range badURLs {
		if p, ok := localHTMLPathFromFileURL(bad); ok {
			t.Errorf("localHTMLPathFromFileURL(%q) = (%q, true), want false", bad, p)
		}
	}

	if runtime.GOOS != "windows" {
		// Group/world-readable .html must fail closed.
		pubPath := filepath.Join(dir, "world.html")
		if err := os.WriteFile(pubPath, []byte("<!doctype html>"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pubPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, ok := localHTMLPathFromFileURL(toFileURL(pubPath)); ok {
			t.Fatalf("localHTMLPathFromFileURL accepted 0644 file")
		}

		// Symlink to .html must fail closed.
		linkPath := filepath.Join(dir, "sym.html")
		if err := os.Symlink(goodPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, ok := localHTMLPathFromFileURL(toFileURL(linkPath)); ok {
			t.Fatalf("localHTMLPathFromFileURL accepted symlink")
		}
	}
}
