package share

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
)

const (
	// MaxUpstreamCAPEMBytes bounds per-share custom CA PEM material so pen.json
	// and IPC payloads stay small and bounded.
	MaxUpstreamCAPEMBytes = 32 << 10 // 32 KiB
	// MaxUpstreamCACerts caps the number of certificates accepted in a single
	// per-share custom CA bundle.
	MaxUpstreamCACerts      = 16
	upstreamTLSProbeTimeout = 5 * time.Second
)

var (
	// ErrUpstreamCertMismatch is returned by VerifyConnection when a pinned
	// HTTPS upstream presents a leaf certificate whose SPKI SHA-256 does not
	// match the configured pin.
	ErrUpstreamCertMismatch = errors.New("upstream TLS certificate public key mismatch")

	// ErrUpstreamTargetDisallowed marks dial-time refusal of an upstream IP or
	// hostname that violates local/LAN/pinned-HTTPS target scoping.
	ErrUpstreamTargetDisallowed = errors.New("upstream target address not allowed")
)

// UpstreamCertMismatchError carries the expected and observed leaf SPKI SHA-256
// fingerprints while unwrapping to ErrUpstreamCertMismatch.
type UpstreamCertMismatchError struct {
	ExpectedSPKISHA256 string
	ActualSPKISHA256   string
}

func (e *UpstreamCertMismatchError) Error() string {
	if e == nil {
		return ErrUpstreamCertMismatch.Error()
	}
	if e.ActualSPKISHA256 == "" {
		return fmt.Sprintf("%s (expected leaf SPKI SHA-256 %s, peer presented no certificate)", ErrUpstreamCertMismatch.Error(), e.ExpectedSPKISHA256)
	}
	return fmt.Sprintf("%s (expected leaf SPKI SHA-256 %s, got %s)", ErrUpstreamCertMismatch.Error(), e.ExpectedSPKISHA256, e.ActualSPKISHA256)
}

func (e *UpstreamCertMismatchError) Unwrap() error {
	return ErrUpstreamCertMismatch
}

// CertSPKISHA256 returns the canonical lowercase 64-character hex SHA-256
// digest of cert's SubjectPublicKeyInfo (RawSubjectPublicKeyInfo). Pinning
// SPKI rather than whole-certificate DER allows certificate renewals that keep
// the same key pair to continue working.
func CertSPKISHA256(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return "", clierr.Errorf("upstream certificate is missing SubjectPublicKeyInfo")
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

// NormalizeUpstreamCertSHA256 validates and normalizes a leaf SPKI SHA-256 pin
// into canonical lowercase 64-char hex. It accepts an optional case-insensitive
// "sha256:" prefix, colon separators, and whitespace.
func NormalizeUpstreamCertSHA256(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", clierr.Errorf("--upstream-cert-sha256 must not be empty (expected 64 hex characters for leaf SPKI SHA-256)")
	}
	if len(s) >= len("sha256:") && strings.EqualFold(s[:len("sha256:")], "sha256:") {
		s = s[len("sha256:"):]
	}
	var b strings.Builder
	b.Grow(64)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c)
		case c >= 'A' && c <= 'F':
			b.WriteByte(c + ('a' - 'A'))
		case c == ':' || c == ' ' || c == '\t' || c == '\r' || c == '\n':
			continue
		default:
			return "", clierr.Errorf("invalid --upstream-cert-sha256: unexpected character %q (expected 64 hex characters for leaf SPKI SHA-256)", c)
		}
	}
	clean := b.String()
	if len(clean) != sha256.Size*2 {
		return "", clierr.Errorf("invalid --upstream-cert-sha256: got %d hex characters, expected 64 (leaf SPKI SHA-256)", len(clean))
	}
	if decoded, err := hex.DecodeString(clean); err != nil || len(decoded) != sha256.Size {
		return "", clierr.Errorf("invalid --upstream-cert-sha256: must be 64 hex characters (leaf SPKI SHA-256)")
	}
	return clean, nil
}

// NormalizeUpstreamCAPEM parses all PEM blocks sequentially, rejecting zero
// certificates, any leading/intermediate/trailing non-whitespace garbage, any
// non-CERTIFICATE PEM block (including PRIVATE KEY blocks), unparseable X.509
// certificates, >MaxUpstreamCACerts certificates, or inputs exceeding
// MaxUpstreamCAPEMBytes. It returns canonical re-encoded CERTIFICATE PEM blocks.
func NormalizeUpstreamCAPEM(raw string) (string, error) {
	if len(raw) > MaxUpstreamCAPEMBytes {
		return "", clierr.Errorf("upstream CA PEM exceeds %d KiB limit", MaxUpstreamCAPEMBytes>>10)
	}
	rest := bytes.TrimSpace([]byte(raw))
	if len(rest) == 0 {
		return "", clierr.Errorf("upstream CA PEM contains no certificates")
	}

	var out bytes.Buffer
	count := 0
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return "", clierr.Errorf("upstream CA PEM contains unexpected non-PEM data")
		}
		block, next := pem.Decode(rest)
		if block == nil {
			return "", clierr.Errorf("upstream CA PEM contains malformed PEM data")
		}
		if strings.Contains(strings.ToUpper(block.Type), "PRIVATE KEY") {
			return "", clierr.Errorf("upstream CA PEM must contain only certificates, never private keys (found %q)", block.Type)
		}
		if block.Type != "CERTIFICATE" {
			return "", clierr.Errorf("upstream CA PEM must contain only CERTIFICATE blocks (found %q)", block.Type)
		}
		if len(block.Headers) != 0 {
			return "", clierr.Errorf("upstream CA PEM CERTIFICATE block must not contain PEM headers")
		}
		count++
		if count > MaxUpstreamCACerts {
			return "", clierr.Errorf("upstream CA PEM contains more than %d certificates", MaxUpstreamCACerts)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", clierr.Errorf("upstream CA PEM certificate #%d is invalid: %v", count, err)
		}
		out.Write(pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}))
		if out.Len() > MaxUpstreamCAPEMBytes {
			return "", clierr.Errorf("upstream CA PEM exceeds %d KiB limit", MaxUpstreamCAPEMBytes>>10)
		}
		rest = bytes.TrimSpace(next)
	}
	if count == 0 {
		return "", clierr.Errorf("upstream CA PEM contains no certificates")
	}
	return out.String(), nil
}

// LoadUpstreamCAPEMFile reads a user-supplied PEM CA certificate file from the
// local filesystem (expanding leading "~/" and following read-only symlinks
// such as /etc/ssl/certs or package-manager cert files), enforces a regular
// file check and MaxUpstreamCAPEMBytes bound, and returns canonical PEM blocks.
// Only the local CLI should call this; hostd receives inline validated PEM.
func LoadUpstreamCAPEMFile(path string) (string, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return "", clierr.Errorf("--upstream-ca requires a path to a PEM certificate file")
	}
	expanded, err := ExpandHomePath(rawPath)
	if err != nil {
		return "", clierr.Errorf("--upstream-ca: %v", err)
	}
	fi, err := os.Stat(expanded)
	if err != nil {
		return "", clierr.Errorf("--upstream-ca: cannot read %q: %v", rawPath, err)
	}
	if !fi.Mode().IsRegular() {
		return "", clierr.Errorf("--upstream-ca: %q is not a regular file", rawPath)
	}
	f, err := os.Open(expanded)
	if err != nil {
		return "", clierr.Errorf("--upstream-ca: cannot open %q: %v", rawPath, err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return "", clierr.Errorf("--upstream-ca: cannot stat %q: %v", rawPath, err)
	}
	if !ffi.Mode().IsRegular() {
		return "", clierr.Errorf("--upstream-ca: %q is not a regular file", rawPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxUpstreamCAPEMBytes+1))
	if err != nil {
		return "", clierr.Errorf("--upstream-ca: cannot read %q: %v", rawPath, err)
	}
	if len(data) > MaxUpstreamCAPEMBytes {
		return "", clierr.Errorf("--upstream-ca: %q exceeds %d KiB limit", rawPath, MaxUpstreamCAPEMBytes>>10)
	}
	norm, err := NormalizeUpstreamCAPEM(string(data))
	if err != nil {
		return "", clierr.Errorf("--upstream-ca %q: %v", rawPath, err)
	}
	return norm, nil
}

// ValidateUpstreamServerName validates and normalizes a TLS ServerName (SNI and
// hostname verification target) as a strict ASCII DNS hostname: no scheme, no
// port, no IP literal, no wildcards, no whitespace/control characters, max 253
// chars, labels 1-63 chars of [a-z0-9-] not starting/ending with '-', and final
// label not all ASCII digits.
func ValidateUpstreamServerName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", clierr.Errorf("--upstream-servername must not be empty")
	}
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	if s == "" || len(s) > 253 {
		return "", clierr.Errorf("invalid --upstream-servername %q: expected a DNS hostname (1-253 ASCII characters)", raw)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", clierr.Errorf("invalid --upstream-servername %q: IP literals are not allowed (expected a DNS hostname)", raw)
	}
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", clierr.Errorf("invalid --upstream-servername %q: invalid DNS label", raw)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", clierr.Errorf("invalid --upstream-servername %q: DNS labels must not start or end with '-'", raw)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", clierr.Errorf("invalid --upstream-servername %q: only ASCII DNS hostnames (letters, digits, dashes, dots) are allowed", raw)
			}
		}
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", clierr.Errorf("invalid --upstream-servername %q: final label must not be all digits", raw)
	}
	return s, nil
}

// ValidateUpstreamTLSOptions validates and normalizes the upstream HTTPS TLS
// options for a share target. It fails closed if any option is set on a folder,
// unix://, or http:// target, if both certSHA256 and caPEM are set, if any
// value is malformed, or if a pinned/custom-CA target uses a disallowed IP.
func ValidateUpstreamTLSOptions(target string, folder bool, certSHA256, caPEM, serverName string) (normPin, normCA, normSNI string, err error) {
	if certSHA256 == "" && caPEM == "" && serverName == "" {
		return "", "", "", nil
	}
	if folder || strings.HasPrefix(target, "unix://") {
		return "", "", "", clierr.Errorf("upstream TLS options (--upstream-cert-sha256, --upstream-ca, --upstream-servername) are only supported for https:// share targets")
	}
	u, perr := url.Parse(target)
	if perr != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return "", "", "", clierr.Errorf("upstream TLS options (--upstream-cert-sha256, --upstream-ca, --upstream-servername) are only supported for https:// share targets")
	}
	if certSHA256 != "" && caPEM != "" {
		return "", "", "", clierr.Errorf("--upstream-cert-sha256 and --upstream-ca are mutually exclusive; specify only one trust anchor")
	}
	if certSHA256 != "" {
		normPin, err = NormalizeUpstreamCertSHA256(certSHA256)
		if err != nil {
			return "", "", "", err
		}
	}
	if caPEM != "" {
		normCA, err = NormalizeUpstreamCAPEM(caPEM)
		if err != nil {
			return "", "", "", err
		}
	}
	if serverName != "" {
		normSNI, err = ValidateUpstreamServerName(serverName)
		if err != nil {
			return "", "", "", err
		}
	}
	if normPin != "" || normCA != "" {
		host := u.Hostname()
		if IsBlockedMetadataHost(host) {
			return "", "", "", clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "share target %q is a cloud metadata address and cannot be shared", target)
		}
		if ip, ipErr := netip.ParseAddr(host); ipErr == nil && !IsAllowedPinnedHTTPSIP(ip) {
			return "", "", "", clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "pinned or custom-CA HTTPS target %q must be a loopback or private LAN address (RFC 1918 / ULA)", target)
		}
	}
	return normPin, normCA, normSNI, nil
}

func verifyPinnedLeafSPKI(cs tls.ConnectionState, wantHex string, wantBytes []byte) error {
	if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0] == nil || len(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) == 0 {
		return &UpstreamCertMismatchError{ExpectedSPKISHA256: wantHex}
	}
	got := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(got[:], wantBytes) != 1 {
		return &UpstreamCertMismatchError{
			ExpectedSPKISHA256: wantHex,
			ActualSPKISHA256:   hex.EncodeToString(got[:]),
		}
	}
	return nil
}

func buildUpstreamTLSConfig(normPin, normCA, normSNI string) (*tls.Config, error) {
	if normPin != "" && normCA != "" {
		return nil, clierr.Errorf("--upstream-cert-sha256 and --upstream-ca are mutually exclusive")
	}
	if normPin != "" {
		wantBytes, err := hex.DecodeString(normPin)
		if err != nil || len(wantBytes) != sha256.Size {
			return nil, clierr.Errorf("invalid --upstream-cert-sha256 pin")
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: normSNI,
			// Standard chain/expiry/hostname checks are disabled ONLY in the
			// explicit SPKI-pinned branch so self-signed or expired LAN certs
			// matching the pinned public key work as the sole trust anchor.
			// VerifyConnection enforces the exact leaf SPKI SHA-256 on every
			// full and resumed TLS handshake.
			InsecureSkipVerify: true, // #nosec G402 -- pinned leaf SPKI SHA-256 verified in VerifyConnection
			VerifyConnection: func(cs tls.ConnectionState) error {
				return verifyPinnedLeafSPKI(cs, normPin, wantBytes)
			},
		}, nil
	}
	if normCA != "" {
		// Dedicated per-share trust pool containing ONLY the user-supplied CA
		// certificates (never mutates or inherits system roots).
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(normCA)) {
			return nil, clierr.Errorf("upstream CA PEM contains no valid certificates")
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: normSNI,
		}, nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: normSNI,
	}, nil
}

// UpstreamTLSProbeResult describes the outcome of probing an https:// upstream
// with standard system-root verification for interactive TOFU inspection.
type UpstreamTLSProbeResult struct {
	Trusted       bool
	UntrustedCert bool
	Unreachable   bool
	Err           error

	RemoteIP    string
	SPKISHA256  string
	Subject     string
	Issuer      string
	DNSNames    []string
	IPAddresses []string
	NotBefore   time.Time
	NotAfter    time.Time
	Expired     bool
	VerifyErr   string
}

// ProbeUpstreamTLS dials an https:// upstream using the strict loopback or
// pinned-LAN dialer and runs a standard system-roots TLS handshake
// (InsecureSkipVerify: false) with a 5-second timeout. If verification fails
// with *tls.CertificateVerificationError, it extracts the leaf certificate's
// SPKI SHA-256 and metadata from UnverifiedCertificates without making a second
// connection. Disallowed target IPs are returned as errors immediately; network
// reachability failures return Unreachable: true with nil error.
func ProbeUpstreamTLS(ctx context.Context, target, serverName string, identityHeaders bool) (*UpstreamTLSProbeResult, error) {
	return probeUpstreamTLSWithLookup(ctx, target, serverName, identityHeaders, nil)
}

func probeUpstreamTLSWithLookup(
	ctx context.Context,
	target, serverName string,
	identityHeaders bool,
	dnsLookup func(context.Context, string) ([]net.IPAddr, error),
) (*UpstreamTLSProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return nil, clierr.Errorf("invalid https:// share target %q", target)
	}
	normSNI := ""
	if serverName != "" {
		normSNI, err = ValidateUpstreamServerName(serverName)
		if err != nil {
			return nil, err
		}
	}
	host := u.Hostname()
	if IsBlockedMetadataHost(host) {
		return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "share target %q is a cloud metadata address and cannot be shared", target)
	}
	isLoopbackHost := loopbackdns.IsLocalhostName(strings.ToLower(strings.TrimSpace(host)))
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		if identityHeaders && !IsLoopbackIP(ip) {
			return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "--identity-headers requires a loopback target, got %q", target)
		}
		if !IsAllowedPinnedHTTPSIP(ip) {
			return nil, clierr.WrapErrorf(ErrUpstreamTargetDisallowed, "pinned or custom-CA HTTPS target %q must be a loopback or private LAN address (RFC 1918 / ULA)", target)
		}
		isLoopbackHost = IsLoopbackIP(ip)
	}

	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialAddr := net.JoinHostPort(host, port)

	var dialFn func(context.Context, string, string) (net.Conn, error)
	if identityHeaders || isLoopbackHost {
		dialFn = LoopbackOnlyDialContext(dnsLookup, nil)
	} else {
		dialFn = PinnedHTTPSDialContext(dnsLookup, nil)
	}

	probeCtx, cancel := context.WithTimeout(ctx, upstreamTLSProbeTimeout)
	defer cancel()

	rawConn, err := dialFn(probeCtx, "tcp", dialAddr)
	if err != nil {
		if errors.Is(err, ErrUpstreamTargetDisallowed) {
			return nil, err
		}
		return &UpstreamTLSProbeResult{Unreachable: true, Err: err}, nil
	}
	defer rawConn.Close()

	remoteIP := ""
	if ra := rawConn.RemoteAddr(); ra != nil {
		if h, _, splitErr := net.SplitHostPort(ra.String()); splitErr == nil {
			remoteIP = h
		} else {
			remoteIP = ra.String()
		}
	}

	sni := normSNI
	if sni == "" {
		sni = host
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: sni,
	})
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) && len(certErr.UnverifiedCertificates) > 0 && certErr.UnverifiedCertificates[0] != nil {
			leaf := certErr.UnverifiedCertificates[0]
			spkiHex, spkiErr := CertSPKISHA256(leaf)
			if spkiErr != nil {
				return nil, spkiErr
			}
			dnsNames := append([]string(nil), leaf.DNSNames...)
			sort.Strings(dnsNames)
			ipAddrs := make([]string, 0, len(leaf.IPAddresses))
			for _, ip := range leaf.IPAddresses {
				ipAddrs = append(ipAddrs, ip.String())
			}
			sort.Strings(ipAddrs)
			verifyMsg := certErr.Error()
			if certErr.Err != nil {
				verifyMsg = certErr.Err.Error()
			}
			now := time.Now()
			return &UpstreamTLSProbeResult{
				Trusted:       false,
				UntrustedCert: true,
				RemoteIP:      remoteIP,
				SPKISHA256:    spkiHex,
				Subject:       leaf.Subject.String(),
				Issuer:        leaf.Issuer.String(),
				DNSNames:      dnsNames,
				IPAddresses:   ipAddrs,
				NotBefore:     leaf.NotBefore,
				NotAfter:      leaf.NotAfter,
				Expired:       now.After(leaf.NotAfter),
				VerifyErr:     verifyMsg,
			}, nil
		}
		return &UpstreamTLSProbeResult{
			Unreachable: true,
			RemoteIP:    remoteIP,
			Err:         err,
		}, nil
	}
	_ = tlsConn.Close()
	return &UpstreamTLSProbeResult{
		Trusted:  true,
		RemoteIP: remoteIP,
	}, nil
}
