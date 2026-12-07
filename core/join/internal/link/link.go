package link

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/internal/shortcode"
)

// Link is what a person is handed:
//
//	invite:      https://<host>/join#i=<short code>  (or legacy #t=<hmi_...>)
//	pen code:    https://<host>/join#c=<pen code>    (or <pen>/<code> or <host>/<code>)
//	device:      https://<host>/join#d=<short code>  (or legacy #k=<device key>)
//	server share: https://<host>/join#s=<short code> (or legacy #k=<key>&for=share)
//
// The fragment never leaves this machine except as the redeem request.
type Link struct {
	Host        string // the network's public control host
	InviteToken string
	DeviceKey   string
	CodeHint    string // UI hint prefix from fragment: "d", "s", "i", "c", or "" (never trusted for role)
	ShortCode   string // formatted xxxx-xxxx-xxxx when parsed from a short code
	ForShare    bool   // a server link: only for `hogman share`, never a whole-computer join
	IsPenCode   bool   // true when parsed from a pen code (#c=) or bare <pen>/<code>
}

const (
	// DefaultGateDomain is appended to bare "<pen>/<code>" join targets.
	DefaultGateDomain = "gate.hogman.network"
	// PenCodeAlphabet is true 32-symbol lowercase Crockford base32.
	PenCodeAlphabet = shortcode.Alphabet
	// PenCodeLength is the canonical character length (12 * 5 = 60 bits).
	PenCodeLength = shortcode.Length
	// PenCodeTokenPrefix is prepended to canonical pen codes on /hogman/v1/redeem.
	PenCodeTokenPrefix = shortcode.PenCodeTokenPrefix
	// OneTimeCodeTokenPrefix is prepended to canonical short one-time codes on /hogman/v1/redeem.
	OneTimeCodeTokenPrefix = shortcode.OneTimeCodeTokenPrefix
)

// CanonicalizePenCode normalizes a human-entered pen code (stripping whitespace
// and ASCII/Unicode hyphens, lowercasing, and decoding Crockford confusables
// o->0, i/l->1) and verifies it is exactly 12 valid Crockford base32 symbols.
func CanonicalizePenCode(raw string) (string, bool) {
	return shortcode.Canonicalize(raw)
}

// FormatPenCode formats a 12-character canonical pen code as xxxx-xxxx-xxxx.
func FormatPenCode(canonical string) string {
	return shortcode.Format(canonical)
}

// TrimMatchingQuotes removes a single pair of matching surrounding single,
// double, or curly quotes.
func TrimMatchingQuotes(s string) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) >= 2 {
		first, last := runes[0], runes[len(runes)-1]
		if (first == '\'' && last == '\'') ||
			(first == '"' && last == '"') ||
			(first == '\u2018' && last == '\u2019') ||
			(first == '\u201c' && last == '\u201d') {
			return strings.TrimSpace(string(runes[1 : len(runes)-1]))
		}
	}
	return s
}

// LooksLikePenCode reports whether raw looks like a short "<pen>/<code>",
// "<host[:port]>/<code>", or mis-typed "<pen>\<code>" pen code argument (as
// opposed to a filesystem path, URL, or subcommand name).
func LooksLikePenCode(raw string) bool {
	s := TrimMatchingQuotes(raw)
	if s == "" || strings.Contains(s, "://") || strings.ContainsAny(s, " \t\r\n?#@%") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "-") {
		return false
	}
	sep := "/"
	if !strings.Contains(s, "/") && strings.Contains(s, `\`) {
		sep = `\`
	}
	if strings.Count(s, sep) != 1 {
		return false
	}
	head, code, _ := strings.Cut(s, sep)
	if head == "" || code == "" {
		return false
	}
	_, ok := CanonicalizePenCode(code)
	return ok
}

func validateShortPenHost(head, gateDomain string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(head))
	if h == "" || strings.ContainsAny(h, " \t\r\n@?#%/\\") {
		return "", fmt.Errorf("invalid pen or host %q", head)
	}
	if strings.Contains(h, ":") {
		hostPart, portPart, err := net.SplitHostPort(h)
		if err != nil || hostPart == "" || portPart == "" {
			return "", fmt.Errorf("invalid host:port %q", head)
		}
		if !ValidPublicDNSName(hostPart) {
			return "", fmt.Errorf("invalid gate hostname %q", head)
		}
		return hostPart + ":" + portPart, nil
	}
	if strings.Contains(h, ".") {
		if !ValidPublicDNSName(h) {
			return "", fmt.Errorf("invalid gate hostname %q", head)
		}
		return h, nil
	}
	if !dnsLabelRE.MatchString(h) {
		return "", fmt.Errorf("invalid pen name %q (use letters, digits, and dashes)", head)
	}
	gd := strings.ToLower(strings.TrimSpace(gateDomain))
	if gd == "" {
		gd = strings.ToLower(strings.TrimSpace(os.Getenv("HOGMAN_GATE_DOMAIN")))
	}
	if gd == "" {
		gd = DefaultGateDomain
	}
	gd = strings.TrimPrefix(strings.TrimSuffix(gd, "."), ".")
	if !ValidPublicDNSName(gd) {
		return "", fmt.Errorf("invalid gate domain %q", gd)
	}
	return h + "." + gd, nil
}

// Parse parses and validates a Hogman invite, pen code, or device join link.
func Parse(raw string) (*Link, error) {
	return ParseWithGateDomain(raw, "")
}

// ParseWithGateDomain parses a Hogman join URL or short "<pen>/<code>" pen code,
// resolving bare pen labels under gateDomain (or HOGMAN_GATE_DOMAIN / gate.hogman.network).
func ParseWithGateDomain(raw, gateDomain string) (*Link, error) {
	cleaned := TrimMatchingQuotes(raw)
	if cleaned == "" {
		return nil, errors.New("empty join link or pen code")
	}
	if !strings.Contains(cleaned, "://") {
		if strings.Contains(cleaned, `\`) && !strings.Contains(cleaned, "/") {
			return nil, errors.New("use '/' instead of '\\' in a pen code (for example: bobo/k7m4-p9x2-q3w8)")
		}
		if strings.Count(cleaned, "/") == 1 && !strings.HasPrefix(cleaned, "/") && !strings.HasPrefix(cleaned, ".") {
			head, rawCode, _ := strings.Cut(cleaned, "/")
			if strings.ContainsAny(cleaned, " \t\r\n@?#%") {
				return nil, errors.New("invalid pen code (expected <pen>/<code>, for example: bobo/k7m4-p9x2-q3w8)")
			}
			host, err := validateShortPenHost(head, gateDomain)
			if err != nil {
				return nil, err
			}
			canon, ok := CanonicalizePenCode(rawCode)
			if !ok {
				return nil, errors.New("invalid pen code (expected 12 characters like k7m4-p9x2-q3w8)")
			}
			return &Link{
				Host:        host,
				InviteToken: PenCodeTokenPrefix + canon,
				ShortCode:   FormatPenCode(canon),
				IsPenCode:   true,
			}, nil
		}
	}

	u, err := url.Parse(cleaned)
	if err != nil {
		// Never include url.Error.URL (or its raw fragment) in returned error text
		// because join URLs carry secret invite/device tokens after '#'.
		return nil, errors.New("not a valid link (expected https://<host>/join#... or <pen>/<code>)")
	}
	if u.User != nil {
		return nil, errors.New("the link must not contain credentials")
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the link must start with https:// (or use a pen code like bobo/k7m4-p9x2-q3w8)")
	}
	if strings.TrimSuffix(u.Path, "/") != "/join" {
		return nil, errors.New("this is not a join link (expected https://<host>/join#...)")
	}
	q, err := url.ParseQuery(u.Fragment)
	if err != nil {
		return nil, errors.New("the part after # is damaged")
	}
	if q.Get("fp") != "" {
		return nil, errors.New("this link is from an older release (carries fp=) and is no longer supported; ask whoever sent it for a fresh one")
	}
	tokT := q.Get("t")
	tokC := q.Get("c")
	tokD := q.Get("d")
	tokS := q.Get("s")
	tokI := q.Get("i")
	tokK := q.Get("k")
	forShare := q.Get("for") == "share"

	present := 0
	for _, v := range []string{tokT, tokC, tokD, tokS, tokI, tokK} {
		if v != "" {
			present++
		}
	}
	if present == 0 {
		return nil, errors.New("the link has no invite, pen code, or device key in it; was it copied whole?")
	}
	if present > 1 {
		return nil, errors.New("the link has more than one join credential in it")
	}
	if tokC != "" {
		if forShare {
			return nil, errors.New("pen codes cannot be used with for=share")
		}
		canon, ok := CanonicalizePenCode(tokC)
		if !ok {
			return nil, errors.New("the pen code in this link is invalid; ask the admin for a fresh one")
		}
		return &Link{
			Host:        strings.ToLower(u.Host),
			InviteToken: PenCodeTokenPrefix + canon,
			CodeHint:    "c",
			ShortCode:   FormatPenCode(canon),
			IsPenCode:   true,
		}, nil
	}
	if tokD != "" || tokS != "" || tokI != "" {
		hint, rawCode := "d", tokD
		if tokS != "" {
			hint, rawCode = "s", tokS
		} else if tokI != "" {
			hint, rawCode = "i", tokI
		}
		canon, ok := CanonicalizePenCode(rawCode)
		if !ok {
			return nil, errors.New("the setup code in this link is invalid; ask for a fresh one")
		}
		return &Link{
			Host:        strings.ToLower(u.Host),
			InviteToken: OneTimeCodeTokenPrefix + canon,
			CodeHint:    hint,
			ShortCode:   FormatPenCode(canon),
			ForShare:    hint == "s",
		}, nil
	}
	return &Link{
		Host:        strings.ToLower(u.Host),
		InviteToken: tokT,
		DeviceKey:   tokK,
		ForShare:    forShare,
	}, nil
}

var (
	HandleRE      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)
	dnsLabelRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	nonHostnameRE = regexp.MustCompile(`[^a-z0-9-]+`)
	penQueryRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	meshRanges    = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
)

// InMeshRanges reports whether ip falls within the Tailscale/Headscale CGNAT mesh range.
func InMeshRanges(ip netip.Addr) bool {
	for _, r := range meshRanges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidPublicDNSName validates a canonical lowercase public DNS name with at least two labels.
func ValidPublicDNSName(name string) bool {
	if name == "" || len(name) > 253 || name != strings.ToLower(name) ||
		strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if !dnsLabelRE.MatchString(lbl) {
			return false
		}
	}
	return true
}

// ValidatePublicZone enforces the binding between a control gate host and its claimed pen zone.
func ValidatePublicZone(inviteHost, zone string) error {
	h := strings.TrimSpace(inviteHost)
	if hostPart, _, err := net.SplitHostPort(h); err == nil {
		h = hostPart
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if net.ParseIP(h) != nil || !ValidPublicDNSName(h) {
		return clierr.Errorf("%s is not a valid domain name for public certificates", inviteHost)
	}
	if !ValidPublicDNSName(zone) || strings.HasSuffix(zone, ".hogman") {
		return clierr.Errorf("%s sent an unexpected network name %q", inviteHost, zone)
	}
	eTLD1, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return clierr.Errorf("%s is not under a registrable public domain: %v", inviteHost, err)
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(zone); err != nil {
		return clierr.Errorf("%s sent an invalid public network name %q", inviteHost, zone)
	}
	// Hosted gates (<pen>.gate.<base>) must bind exclusively to <pen>.pens.<base>.
	if parts := strings.SplitN(h, ".", 3); len(parts) == 3 && parts[1] == "gate" && parts[0] != "" && parts[2] != "" &&
		(parts[2] == eTLD1 || strings.HasSuffix(parts[2], "."+eTLD1)) {
		want := parts[0] + ".pens." + parts[2]
		if zone != want {
			return clierr.Errorf("refusing: %s claimed zone %q instead of %q", inviteHost, zone, want)
		}
		return nil
	}
	// Self-hosted gates must choose a strict subdomain of the gate's registrable domain.
	if !strings.HasSuffix(zone, "."+eTLD1) || len(zone) <= len("."+eTLD1) {
		return clierr.Errorf("refusing: %s claimed zone %q outside %s", inviteHost, zone, eTLD1)
	}
	return nil
}

const MaxHostnameLen = 63

// SanitizeHostname normalizes a computer hostname into a single safe DNS label.
// Rejects hostnames longer than 63 characters rather than truncating them.
func SanitizeHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.Split(h, ".")[0]
	h = nonHostnameRE.ReplaceAllString(h, "-")
	h = strings.Trim(h, "-")
	if len(h) > MaxHostnameLen {
		return "", clierr.Errorf("device name %q is %d characters (max %d) — pick a shorter name with --hostname", h, len(h), MaxHostnameLen)
	}
	return h, nil
}

// DefaultHostname returns the sanitized local OS hostname or "device".
func DefaultHostname() (string, error) {
	raw, _ := os.Hostname()
	h, err := SanitizeHostname(raw)
	if err != nil {
		return "", clierr.Errorf("this computer's hostname %q is over %d characters — pick a shorter device name with --hostname", raw, MaxHostnameLen)
	}
	if h != "" {
		return h, nil
	}
	return "device", nil
}

// ValidatePenQuery ensures a --pen / HOGMAN_PEN value is a valid DNS label or zone name.
func ValidatePenQuery(raw string) (string, error) {
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if q == "" || len(q) > 253 || !penQueryRE.MatchString(q) {
		return "", clierr.Errorf("invalid pen name %q: must be a DNS name or short pen label (letters, digits, dashes, dots)", raw)
	}
	return q, nil
}

// HostOf returns the bare lowercase hostname of a URL ("" if invalid or empty).
func HostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// PenMatchesQuery reports whether a pen (zone + optional control host) matches
// a user query: exact full zone, exact control host, or exact first DNS label.
func PenMatchesQuery(zone, loginServer, query string) bool {
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(query)), ".")
	if q == "" {
		return false
	}
	z := strings.ToLower(zone)
	if q == z {
		return true
	}
	if h := HostOf(loginServer); h != "" && q == h {
		return true
	}
	if !strings.Contains(q, ".") {
		if first, _, ok := strings.Cut(z, "."); ok && first == q {
			return true
		}
	}
	return false
}

// ShortPenLabel returns the leading DNS label of a pen zone.
func ShortPenLabel(zone string) string {
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if first, _, ok := strings.Cut(z, "."); ok && first != "" {
		return first
	}
	return z
}

// SingleLine folds a potentially multi-line message or command output onto one
// line by joining non-empty lines with "; " (never dropping lines) and
// replacing control and Unicode format/BiDi characters (unicode.IsControl /
// unicode.Cf) with '?' so terminal output stays intact and safe.
func SingleLine(s string) string {
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n").Replace(s)
	var parts []string
	for _, rawLine := range strings.Split(s, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		var b strings.Builder
		b.Grow(len(line))
		for _, r := range line {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				b.WriteByte('?')
			} else {
				b.WriteRune(r)
			}
		}
		parts = append(parts, b.String())
	}
	return strings.Join(parts, "; ")
}
