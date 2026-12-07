//go:build windows

package loopbackdns

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWindowsCommentedHostsLocalhostResolution verifies localhost resolution on real
// Windows runners: even when the Windows hosts file has localhost commented out
// and Go runs with the pure-Go resolver (GODEBUG=netdns=go), loopbackdns
// resolves and dials localhost and *.localhost strictly on 127.0.0.1 / ::1 and
// fails closed with NXDOMAIN for non-localhost / search-domain names.
func TestWindowsCommentedHostsLocalhostResolution(t *testing.T) {
	if os.Getenv("HOGMAN_LOOPBACKDNS_NETDNS_SUBPROC") == "1" {
		runWindowsNetdnsGoAssertions(t)
		return
	}

	// Verify the Windows system hosts file convention (or fixture) where
	// localhost entries are commented out.
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot != "" {
		hostsPath := filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts")
		if b, err := os.ReadFile(hostsPath); err == nil {
			if hasUncommentedLocalhost(string(b)) {
				t.Logf("note: %s has an uncommented localhost entry; still verifying commented-out fixture + netdns=go", hostsPath)
			} else {
				t.Logf("confirmed %s has localhost commented out (stock Windows default)", hostsPath)
			}
		}
	}

	// Also verify our commented-out Windows hosts file fixture parser sanity.
	const stockWindowsHosts = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n"
	if hasUncommentedLocalhost(stockWindowsHosts) {
		t.Fatal("stock Windows hosts fixture unexpectedly parsed as uncommented")
	}

	// Re-exec this test under GODEBUG=netdns=go to exercise Go's pure-Go DNS
	// path on Windows directly.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestWindowsCommentedHostsLocalhostResolution$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=netdns=go", "HOGMAN_LOOPBACKDNS_NETDNS_SUBPROC=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GODEBUG=netdns=go subprocess failed: %v\n%s", err, out)
	}
}

func runWindowsNetdnsGoAssertions(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Direct LookupIPAddr never consults Windows hosts or upstream DNS.
	for _, host := range []string{"localhost", "app.localhost", "sub.app.localhost."} {
		addrs, err := LookupIPAddr(ctx, host)
		if err != nil {
			t.Fatalf("LookupIPAddr(%q): %v", host, err)
		}
		if len(addrs) != 2 || addrs[0].IP.String() != "127.0.0.1" || addrs[1].IP.String() != "::1" {
			t.Fatalf("LookupIPAddr(%q) = %v, want [127.0.0.1 ::1]", host, addrs)
		}
	}
	if _, err := LookupIPAddr(ctx, "localhost.lan"); err == nil {
		t.Fatal("LookupIPAddr(localhost.lan) unexpectedly succeeded")
	} else {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("LookupIPAddr(localhost.lan) = %T (%v), want NXDOMAIN", err, err)
		}
	}

	// 2. Production NewDialContext dials a real loopback HTTP server via
	//    localhost and *.localhost under GODEBUG=netdns=go without consulting
	//    Windows hosts or upstream DNS, and fails closed on search-domain names.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+r.Host)
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		Proxy:       nil,
		DialContext: NewDialContext(&net.Dialer{Timeout: 3 * time.Second}),
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: tr}

	for _, host := range []string{"localhost", "winapp.localhost"} {
		resp, err := client.Get("http://" + net.JoinHostPort(host, port))
		if err != nil {
			t.Fatalf("GET http://%s:%s failed under netdns=go: %v", host, port, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "ok:") {
			t.Fatalf("GET http://%s:%s = (%d, %q)", host, port, resp.StatusCode, string(body))
		}
	}
	if resp, err := client.Get("http://" + net.JoinHostPort("localhost.lan", port)); err == nil {
		_ = resp.Body.Close()
		t.Fatal("GET http://localhost.lan unexpectedly succeeded")
	} else {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("GET http://localhost.lan err = %T (%v), want NXDOMAIN", err, err)
		}
	}
}

func hasUncommentedLocalhost(contents string) bool {
	sc := bufio.NewScanner(strings.NewReader(contents))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, name := range fields[1:] {
			if strings.EqualFold(name, "localhost") {
				return true
			}
		}
	}
	return false
}
