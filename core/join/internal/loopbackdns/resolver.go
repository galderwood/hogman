// Package loopbackdns provides a non-forwarding localhost / *.localhost
// resolver and loopback-only dialer.
//
// Under Go's pure-Go DNS resolver, Windows' default hosts file comments out
// localhost, which can cause localhost lookups to leak to upstream DNS or
// expand via DHCP search domains (such as localhost.lan). This package answers
// localhost and *.localhost strictly with 127.0.0.1 and ::1, returns NXDOMAIN
// for every other name, never forwards queries upstream, and never applies
// search-domain expansion.
package loopbackdns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// IsLocalhostName reports whether host is "localhost" or a valid subdomain of
// "localhost" (RFC 6761), case-insensitively, allowing at most one trailing dot.
func IsLocalhostName(host string) bool {
	if host == "" {
		return false
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	lower := strings.ToLower(name)
	if lower != "localhost" && !strings.HasSuffix(lower, ".localhost") {
		return false
	}
	labels := strings.Split(lower, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// LookupIPAddr resolves localhost and *.localhost strictly to 127.0.0.1 and ::1
// without reading OS hosts files, expanding search domains, or forwarding any
// query to upstream DNS. Every other hostname returns a *net.DNSError with
// IsNotFound set (NXDOMAIN).
func LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if IsLocalhostName(host) {
		return []net.IPAddr{
			{IP: net.IPv4(127, 0, 0, 1)},
			{IP: append(net.IP(nil), net.IPv6loopback...)},
		}, nil
	}
	return nil, &net.DNSError{
		Err:        "no such host",
		Name:       host,
		IsNotFound: true,
	}
}

// NewDialContext returns a DialContext function that dials only loopback IP
// literals and localhost / *.localhost (resolved via LookupIPAddr without ever
// querying OS hosts files or upstream DNS). Any non-loopback IP or non-localhost
// hostname fails closed.
func NewDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := base
	if d == nil {
		d = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			unmapped := ip.Unmap()
			if !unmapped.IsLoopback() {
				return nil, fmt.Errorf("loopbackdns: refusing non-loopback address %q", host)
			}
			target := unmapped.String()
			if ip.Zone() != "" {
				target = ip.String()
			}
			return d.DialContext(ctx, network, net.JoinHostPort(target, port))
		}
		addrs, err := LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		tried := false
		for _, a := range addrs {
			if strings.HasSuffix(network, "4") && a.IP.To4() == nil {
				continue
			}
			if strings.HasSuffix(network, "6") && a.IP.To4() != nil {
				continue
			}
			tried = true
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if !tried {
			return nil, fmt.Errorf("loopbackdns: no matching address family for %q on %s", host, network)
		}
		return nil, lastErr
	}
}
