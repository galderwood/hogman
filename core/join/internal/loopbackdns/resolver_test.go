package loopbackdns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIsLocalhostName(t *testing.T) {
	valid := []string{
		"localhost",
		"LOCALHOST",
		"localhost.",
		"app.localhost",
		"APP.LocalHost.",
		"a.b.c.localhost",
		"my-app-1.localhost",
	}
	for _, host := range valid {
		if !IsLocalhostName(host) {
			t.Errorf("IsLocalhostName(%q) = false, want true", host)
		}
	}

	invalid := []string{
		"",
		".",
		".localhost",
		"..localhost",
		"localhost..",
		"localhost.lan",
		"localhost.localdomain",
		"notlocalhost",
		"example.com",
		"-bad.localhost",
		"bad-.localhost",
		"bad_underscore.localhost",
		"bad space.localhost",
		"127.0.0.1",
		"::1",
		strings.Repeat("a", 64) + ".localhost",
	}
	for _, host := range invalid {
		if IsLocalhostName(host) {
			t.Errorf("IsLocalhostName(%q) = true, want false", host)
		}
	}
}

func TestLookupIPAddr(t *testing.T) {
	ctx := context.Background()
	for _, host := range []string{"localhost", "LOCALHOST.", "sub.localhost", "a.b.localhost."} {
		addrs, err := LookupIPAddr(ctx, host)
		if err != nil {
			t.Fatalf("LookupIPAddr(%q): unexpected error: %v", host, err)
		}
		if len(addrs) != 2 {
			t.Fatalf("LookupIPAddr(%q): got %d addrs, want 2 (%v)", host, len(addrs), addrs)
		}
		if addrs[0].IP.String() != "127.0.0.1" || addrs[1].IP.String() != "::1" {
			t.Fatalf("LookupIPAddr(%q) = %v, want [127.0.0.1 ::1]", host, addrs)
		}
	}

	for _, host := range []string{"example.com", "localhost.lan", "notlocalhost", ".localhost", "192.168.1.1"} {
		addrs, err := LookupIPAddr(ctx, host)
		if err == nil {
			t.Fatalf("LookupIPAddr(%q) = %v, want NXDOMAIN error", host, addrs)
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("LookupIPAddr(%q) err = %T (%v), want *net.DNSError with IsNotFound=true", host, err, err)
		}
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := LookupIPAddr(canceled, "localhost"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LookupIPAddr(canceled) = %v, want context.Canceled", err)
	}
}

func TestNewDialContext(t *testing.T) {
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

	for _, host := range []string{"localhost", "app.localhost", "127.0.0.1"} {
		resp, err := client.Get("http://" + net.JoinHostPort(host, port))
		if err != nil {
			t.Fatalf("GET http://%s:%s failed: %v", host, port, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "ok:") {
			t.Fatalf("GET http://%s:%s = (%d, %q)", host, port, resp.StatusCode, string(body))
		}
	}

	// Refuses non-loopback IP and non-localhost names without touching the network.
	dial := NewDialContext(&net.Dialer{Timeout: time.Second})
	ctx := context.Background()
	for _, target := range []string{"8.8.8.8:80", "169.254.169.254:80", "example.com:80", "localhost.lan:80"} {
		conn, err := dial(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dial(%q) unexpectedly succeeded", target)
		}
	}
}
