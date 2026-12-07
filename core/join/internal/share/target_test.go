package share

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestValidateIdentityTargetLocalhost(t *testing.T) {
	allowed := []string{
		"http://localhost:8080",
		"https://LOCALHOST.:8443",
		"http://app.localhost:3000",
		"http://sub.app.localhost:3000",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"unix:///tmp/hogman-app.sock",
	}
	for _, target := range allowed {
		if err := ValidateIdentityTarget(target, false); err != nil {
			t.Errorf("ValidateIdentityTarget(%q, false) = %v, want nil", target, err)
		}
	}

	rejected := []string{
		"http://localhost.lan:8080",
		"http://localhost.localdomain:8080",
		"http://notlocalhost:8080",
		"http://192.168.1.10:8080",
		"http://169.254.169.254:80",
		"http://example.com:8080",
	}
	for _, target := range rejected {
		if err := ValidateIdentityTarget(target, false); err == nil {
			t.Errorf("ValidateIdentityTarget(%q, false) = nil, want error", target)
		}
	}

	if err := ValidateIdentityTarget("/tmp", true); err == nil {
		t.Error("ValidateIdentityTarget(folder=true) = nil, want error")
	}
}

func TestLocalOrLANDialContextShortCircuitsLocalhost(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fallbackCalls := 0
	var dialed []string
	dialFn := LocalOrLANDialContext(
		func(_ context.Context, host string) ([]net.IPAddr, error) {
			fallbackCalls++
			if host == "nas.local" {
				return []net.IPAddr{{IP: net.ParseIP("192.168.1.50")}}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return c1, nil
		},
	)

	// localhost and *.localhost resolve via loopbackdns without ever invoking fallback lookup.
	for _, target := range []string{"localhost:8080", "app.localhost:9000", "LOCALHOST.:3000"} {
		if _, err := dialFn(context.Background(), "tcp", target); err != nil {
			t.Fatalf("LocalOrLANDialContext(%q) failed: %v", target, err)
		}
	}
	if fallbackCalls != 0 {
		t.Fatalf("fallback lookup called %d times for localhost targets, want 0", fallbackCalls)
	}
	wantDialed := []string{"127.0.0.1:8080", "127.0.0.1:9000", "127.0.0.1:3000"}
	if len(dialed) != len(wantDialed) {
		t.Fatalf("dialed = %v, want %v", dialed, wantDialed)
	}
	for i := range wantDialed {
		if dialed[i] != wantDialed[i] {
			t.Fatalf("dialed[%d] = %q, want %q", i, dialed[i], wantDialed[i])
		}
	}

	// Non-localhost LAN names still use the fallback lookup.
	if _, err := dialFn(context.Background(), "tcp", "nas.local:8080"); err != nil {
		t.Fatalf("LocalOrLANDialContext(nas.local:8080) failed: %v", err)
	}
	if fallbackCalls != 1 || dialed[len(dialed)-1] != "192.168.1.50:8080" {
		t.Fatalf("nas.local fallbackCalls=%d dialed=%v", fallbackCalls, dialed)
	}
}

func TestLoopbackOnlyDialContextDefaultNonForwarding(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var dialed []string
	dialFn := LoopbackOnlyDialContext(nil, func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return c1, nil
	})

	for _, target := range []string{"localhost:8080", "app.localhost:8081"} {
		if _, err := dialFn(context.Background(), "tcp", target); err != nil {
			t.Fatalf("LoopbackOnlyDialContext(%q) failed: %v", target, err)
		}
	}
	if len(dialed) != 2 || dialed[0] != "127.0.0.1:8080" || dialed[1] != "127.0.0.1:8081" {
		t.Fatalf("dialed = %v, want [127.0.0.1:8080 127.0.0.1:8081]", dialed)
	}

	// Non-localhost and search-domain names fail closed with NXDOMAIN without dialing.
	for _, target := range []string{"localhost.lan:8080", "example.com:443", "nas.local:8080"} {
		_, err := dialFn(context.Background(), "tcp", target)
		if err == nil {
			t.Fatalf("LoopbackOnlyDialContext(%q) unexpectedly succeeded", target)
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("LoopbackOnlyDialContext(%q) err = %T (%v), want *net.DNSError IsNotFound", target, err, err)
		}
	}
	if len(dialed) != 2 {
		t.Fatalf("unexpected dial on rejected hosts: dialed = %v", dialed)
	}
}
