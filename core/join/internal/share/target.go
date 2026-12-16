package share

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/bridge"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const Usage = `hogman share: put a port, local URL, or folder on a connected server pen

usage:
  hogman share <name> <target>                         share from this server
  hogman share --private-name <target> [--note TEXT]   share under a random hostname (label stays inside the pen)
  hogman share <name> <target> --state-dir <dir>       serve in sealed foreground mode from an enrolled state dir
  hogman share list                                    list what this server shares
  hogman share stop <name>                             take a share down and give its name back

First connect this computer as a server with 'hogman join --server <code>'.
<target> is a port on this computer (3000), a local or LAN web address
(http://localhost:8080, https://192.168.1.10:8006), a unix:// socket, or a
folder (~/Photos or ./site).
<name> becomes https://<name>.<pen-zone>, open to everyone in the pen.
Note: <name> is publicly visible in certificate logs (contents stay private);
don't put anything sensitive in it.

For an https:// LAN upstream with a self-signed certificate, 'hogman share'
probes the certificate and asks for interactive confirmation to pin its leaf
public key (SPKI SHA-256). Non-interactive runs must pass --upstream-cert-sha256
or --upstream-ca explicitly.

options:
  --private-name              use a random hostname so the friendly name stays inside the pen (pair with --note "Label" for the portal directory). Does not hide the pen name, site count, or issuance/renewal timing in certificate logs, and does not change certificate caps.
  --note TEXT                 short one-line description shown on the pen's home page (--note "" clears it)
  --pen ZONE                  which connected server pen (short name or full zone; or set HOGMAN_PEN)
  --state-dir DIR             serve in sealed foreground mode using this enrolled server state directory
  --upstream-host H           optional Host header to send to a unix:// upstream (default: <name>.<zone>)
  --upstream-cert-sha256 HEX  pin an https:// upstream's leaf certificate SPKI SHA-256 fingerprint (64 hex chars; not whole-cert DER SHA-256; survives cert renewal on the same key)
  --upstream-ca FILE          PEM CA certificate file used only for this share's https:// upstream (keeps hostname/IP verification on; never added to system roots)
  --upstream-servername HOST  TLS ServerName (SNI and hostname verification target) for an https:// upstream (useful with --upstream-ca when a LAN cert has no IP SAN)
  --identity-headers          pass verified X-Hogman-* caller identity headers to a local upstream target (use sealed unix:// mode for automatic sign-in)
  --force                     with stop, remove locally from pen.json if the host daemon is stopped
`

var (
	NameRE           = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,3}$`)
	reservedShareNS  = regexp.MustCompile(`^ns[0-9]*$`)
	reservedShareTop = map[string]bool{
		"home": true, "ns": true, "control": true, "derp": true, "api": true,
		"gate": true, "my": true, "registrar": true,
		"search": true, "nodes": true, "www": true, "join": true, "admin": true,
	}
)

func IsReservedName(name string) bool {
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "_acme-challenge" || reservedShareNS.MatchString(l) {
			return true
		}
	}
	return reservedShareTop[labels[len(labels)-1]]
}

var blockedMetadataIPs = map[netip.Addr]bool{
	netip.MustParseAddr("169.254.169.254"): true, // AWS/GCP/Azure/DO/Oracle IMDS
	netip.MustParseAddr("169.254.170.2"):   true, // AWS ECS task metadata
	netip.MustParseAddr("169.254.170.23"):  true, // AWS EKS Pod Identity / ECS metadata
	netip.MustParseAddr("169.254.169.253"): true, // AWS VPC DNS
	netip.MustParseAddr("169.254.169.123"): true, // AWS Time Sync
	netip.MustParseAddr("100.100.100.200"): true, // Alibaba Cloud IMDS
	netip.MustParseAddr("fd00:ec2::254"):   true, // AWS IPv6 IMDS
}

var blockedSharePrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),      // IPv4 link-local & cloud metadata services
	netip.MustParsePrefix("fd00:ec2::/32"),       // AWS IPv6 IMDS / VPC metadata prefix
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"), // Tailscale IPv6 ULA mesh prefix
}

func isBlockedShareIP(ip netip.Addr) bool {
	if blockedMetadataIPs[ip] {
		return true
	}
	for _, pfx := range blockedSharePrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func IsBlockedMetadataHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "metadata.google.internal" || h == "metadata.goog" || h == "instance-data"
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsAllowedIP reports whether addr is a local or private LAN address suitable
// as a share target: loopback (127.0.0.0/8, ::1), RFC 1918 (10/8, 172.16/12,
// 192.168/16), non-blocked IPv6 ULA (fc00::/7 excluding fd00:ec2::/32 and
// fd7a:115c:a1e0::/48), or IPv6 link-local LAN (fe80::/10) — always denying
// all IPv4 link-local / cloud metadata endpoints (169.254.0.0/16), unspecified
// or multicast addresses, and public internet IPs.
func IsAllowedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	ip := addr.Unmap()
	if addr.Zone() != "" && !ip.IsLinkLocalUnicast() {
		return false
	}
	if isBlockedShareIP(ip) || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// IsAllowedPinnedHTTPSIP reports whether addr is strictly a loopback
// (127.0.0.0/8, ::1) or private LAN address (RFC 1918 10/8, 172.16/12,
// 192.168/16, or IPv6 ULA fc00::/7 excluding fd00:ec2::/32 and
// fd7a:115c:a1e0::/48) permitted for pinned or custom-CA HTTPS upstreams. It
// rejects zones, cloud metadata IPs/prefixes, unspecified/multicast IPs, all
// link-local ranges (169.254.0.0/16 and fe80::/10), CGNAT (100.64.0.0/10),
// Tailscale ULA (fd7a:115c:a1e0::/48), and public internet addresses.
func IsAllowedPinnedHTTPSIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	ip := addr.Unmap()
	if isBlockedShareIP(ip) || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if cgnatPrefix.Contains(ip) {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// IsLoopbackIP reports whether addr is strictly a loopback address (127.0.0.0/8
// or ::1). Used when --identity-headers is enabled so verified X-Hogman-*
// headers are never sent across a LAN hop.
func IsLoopbackIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// ValidateIdentityTarget enforces that --identity-headers is only used with a
// local upstream target (unix:// socket, localhost, or loopback IP), never a
// static folder or a non-local LAN host.
func ValidateIdentityTarget(target string, folder bool) error {
	if folder {
		return clierr.Errorf("--identity-headers cannot be used with a folder share")
	}
	if strings.HasPrefix(target, "unix://") {
		return nil
	}
	u, err := url.Parse(target)
	if err != nil {
		return clierr.Errorf("--identity-headers: invalid share target %q: %v", target, err)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if loopbackdns.IsLocalhostName(host) {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil && IsLoopbackIP(ip) {
		return nil
	}
	return clierr.Errorf("--identity-headers requires a local target (localhost, *.localhost, 127.0.0.1, ::1, or unix:// socket), got %q", target)
}

// LocalOrLANDialContext enforces at dial time (after resolving DNS) that share
// reverse-proxy requests only ever connect to loopback or private LAN IPs,
// denying cloud metadata endpoints and public internet addresses.
// Localhost and *.localhost are always resolved via the non-forwarding
// loopbackdns resolver without consulting OS hosts files or upstream DNS.
func LocalOrLANDialContext(lookup func(context.Context, string) ([]net.IPAddr, error), dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	baseLookup := lookup
	if baseLookup == nil {
		baseLookup = net.DefaultResolver.LookupIPAddr
	}
	wrapped := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if loopbackdns.IsLocalhostName(host) {
			return loopbackdns.LookupIPAddr(ctx, host)
		}
		return baseLookup(ctx, host)
	}
	return shareDialContext(IsAllowedIP, "only local and private LAN targets are allowed", wrapped, dial)
}

// PinnedHTTPSDialContext enforces at dial time (after resolving DNS and via
// net.Dialer.Control right before OS connect) that pinned or custom-CA HTTPS
// upstreams only ever connect to loopback or private LAN addresses
// (RFC 1918 / IPv6 ULA), denying public IPs, CGNAT, cloud metadata, and all
// link-local addresses (169.254/16 and fe80::/10).
func PinnedHTTPSDialContext(lookup func(context.Context, string) ([]net.IPAddr, error), dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	baseLookup := lookup
	if baseLookup == nil {
		baseLookup = net.DefaultResolver.LookupIPAddr
	}
	wrapped := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if loopbackdns.IsLocalhostName(host) {
			return loopbackdns.LookupIPAddr(ctx, host)
		}
		return baseLookup(ctx, host)
	}
	return shareDialContext(IsAllowedPinnedHTTPSIP, "pinned or custom-CA HTTPS targets must be loopback or private LAN addresses (RFC 1918 / ULA)", wrapped, dial)
}

// LoopbackOnlyDialContext enforces at dial time that upstream connections only
// ever reach loopback addresses (127.0.0.0/8 or ::1). When lookup is nil, it
// uses the non-forwarding loopbackdns resolver so hostnames never leak
// to upstream DNS or expand via DHCP search domains.
func LoopbackOnlyDialContext(lookup func(context.Context, string) ([]net.IPAddr, error), dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if lookup == nil {
		lookup = loopbackdns.LookupIPAddr
	}
	return shareDialContext(IsLoopbackIP, "--identity-headers requires a loopback target", lookup, dial)
}

func dialControlFunc(allowIP func(netip.Addr) bool, reason string) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "refusing to connect to invalid address %q (%s)", address, reason)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !allowIP(ip) {
			return clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "refusing to connect to disallowed address %q (%s)", host, reason)
		}
		return nil
	}
}

func shareDialContext(allowIP func(netip.Addr) bool, reason string, lookup func(context.Context, string) ([]net.IPAddr, error), dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	if dial == nil {
		d := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
			// Defense-in-depth: re-verify the concrete target IP right before
			// OS connect() so no resolver/socket seam can bypass allowIP.
			Control: dialControlFunc(allowIP, reason),
		}
		dial = d.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if IsBlockedMetadataHost(host) {
			return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "refusing to proxy to cloud metadata host %q", host)
		}
		var targets []string
		if ip, err := netip.ParseAddr(host); err == nil {
			if !allowIP(ip) {
				return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "refusing to proxy to disallowed address %q (%s)", host, reason)
			}
			if ip.Zone() != "" {
				targets = []string{ip.String()}
			} else {
				targets = []string{ip.Unmap().String()}
			}
		} else {
			resolved, err := lookup(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(resolved) == 0 {
				return nil, clierr.Errorf("host %q did not resolve to any address", host)
			}
			for _, r := range resolved {
				ip, ok := netip.AddrFromSlice(r.IP)
				if !ok {
					return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "refusing to proxy to invalid resolved address for %q", host)
				}
				ip = ip.Unmap()
				if r.Zone != "" {
					ip = ip.WithZone(r.Zone)
				}
				if !allowIP(ip) {
					return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "refusing to proxy to disallowed address %s resolved for %q (%s)", ip, host, reason)
				}
				targets = append(targets, ip.String())
			}
		}
		var lastErr error
		for _, ipStr := range targets {
			conn, err := dial(ctx, network, net.JoinHostPort(ipStr, port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// ParseTarget parses WHAT: a port, a local/LAN web address, a unix:// socket, or a folder.
func ParseTarget(what string) (target string, folder bool, err error) {
	if n, err := strconv.Atoi(what); err == nil {
		if n < 1 || n > 65535 {
			return "", false, clierr.Errorf("%d is not a port number", n)
		}
		return "http://127.0.0.1:" + what, false, nil
	}
	if strings.HasPrefix(what, "unix://") {
		rawPath := strings.TrimPrefix(what, "unix://")
		clean, err := bridge.ValidateUnixSocketPath(rawPath)
		if err != nil {
			return "", false, err
		}
		return "unix://" + clean, false, nil
	}
	if strings.HasPrefix(what, "http://") || strings.HasPrefix(what, "https://") {
		u, err := url.Parse(what)
		if err != nil || u.Host == "" || u.Hostname() == "" {
			return "", false, clierr.Errorf("%q is not a web address", what)
		}
		if u.User != nil {
			return "", false, clierr.Errorf("the share target must not contain credentials")
		}
		host := u.Hostname()
		if IsBlockedMetadataHost(host) {
			return "", false, clierr.Errorf("%q is a cloud metadata address and cannot be shared", what)
		}
		if ip, err := netip.ParseAddr(host); err == nil && !IsAllowedIP(ip) {
			return "", false, clierr.Errorf("%q is not a local or private LAN address (public internet and cloud metadata addresses cannot be shared)", what)
		}
		if p := u.Port(); p != "" {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", false, clierr.Errorf("%q has an invalid port number %q", what, p)
			}
		}
		return strings.TrimSuffix(u.String(), "/"), false, nil
	}
	expanded, err := ExpandHomePath(what)
	if err != nil {
		return "", false, err
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", false, err
	}
	fi, err := os.Stat(abs)
	if err != nil || !fi.IsDir() {
		return "", false, clierr.Errorf("%q is not a port, a web address (http://localhost:8080) or a folder", what)
	}
	return abs, true, nil
}

// ExpandHomePath expands a leading "~", "~/", or "~\" to the current user's
// home directory so interactive prompts and quoted paths work across platforms.
func ExpandHomePath(raw string) (string, error) {
	if raw == "~" {
		return os.UserHomeDir()
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, raw[2:]), nil
	}
	return raw, nil
}

func ResolveNote(old *state.ShareConfig, note string, noteSet bool) string {
	if noteSet {
		return strings.TrimSpace(note)
	}
	if old != nil {
		return old.Note
	}
	return ""
}

func FormatCertLogNotice(fqdn string) string {
	return fmt.Sprintf("• Note: %s will be publicly visible in certificate logs (contents stay private). Don't put anything sensitive in the name.", fqdn)
}

func FormatPrivateNameNotice(fqdn string) string {
	return fmt.Sprintf("• Private name: %s (only this random name appears in certificate logs; the pen name, site count, and certificate timing are still visible).", fqdn)
}

func FormatPrivateNoteTip() string {
	return `• Tip: pass --note "Label" so members see a readable name in the portal directory instead of the random hostname.`
}

// FormatIdentityTCPWarning returns a one-time warning when --identity-headers
// targets a loopback TCP port instead of a Unix domain socket (sealed mode).
// Returns "" for unix:// targets, where a dedicated 0600 socket inside an
// isolated network_mode: none namespace prevents other host processes from
// forging X-Hogman-* headers.
func FormatIdentityTCPWarning(target string) string {
	if target == "" || strings.HasPrefix(target, "unix://") {
		return ""
	}
	u, err := url.Parse(target)
	if err != nil {
		return fmt.Sprintf("--identity-headers over loopback TCP: any program on this computer (or a DNS-rebinding web page) can connect to %s and claim to be any pen member; for automatic sign-in, use sealed mode (docs/sealed-server.md).", target)
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if port != "" {
		return fmt.Sprintf("--identity-headers over loopback TCP: any program on this computer (or a DNS-rebinding web page) can connect to port %s and claim to be any pen member; for automatic sign-in, use sealed mode (docs/sealed-server.md).", port)
	}
	return fmt.Sprintf("--identity-headers over loopback TCP: any program on this computer (or a DNS-rebinding web page) can connect to %s and claim to be any pen member; for automatic sign-in, use sealed mode (docs/sealed-server.md).", target)
}
