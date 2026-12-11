package penlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// JoinInputKind classifies raw user-supplied join input.
type JoinInputKind int

const (
	// JoinInputLegacy indicates an unlocked URL, bare <pen>/<code> pen code, or
	// other non-Pen-Lock input handled by the legacy link parser.
	JoinInputLegacy JoinInputKind = iota

	// JoinInputPenLockGroup indicates a valid seed-less Pen Lock group token
	// (<pen>/<code>.<32B-rawurl-b64>).
	JoinInputPenLockGroup

	// JoinInputPenLockSeed indicates a valid seed-bearing Pen Lock invite token
	// (<pen>/<code>.<64B-rawurl-b64>).
	JoinInputPenLockSeed

	// JoinInputInvalidPenLock indicates an input resembling a Pen Lock token
	// (<pen>/<code>.<payload>) that failed strict ParseJoinToken validation.
	JoinInputInvalidPenLock

	// JoinInputDisallowedURL indicates a hogman:// custom-scheme URL or an
	// http(s):// URL carrying a Pen Lock member seed or embedded token.
	JoinInputDisallowedURL
)

var (
	// ErrDisallowedHogmanScheme rejects hogman:// custom-scheme URLs.
	ErrDisallowedHogmanScheme = errors.New("refusing hogman:// URL: Pen Lock invites are non-URL tokens, never custom-scheme URLs")

	// ErrDisallowedSeedURL rejects any URL carrying a Pen Lock member seed or embedded token.
	ErrDisallowedSeedURL = errors.New("refusing URL carrying a Pen Lock invite or member seed: locked-pen invites are never URLs")

	// ErrSeedBearingArgv rejects seed-bearing Pen Lock tokens passed via CLI arguments.
	ErrSeedBearingArgv = errors.New("refusing seed-bearing Pen Lock invite token in command arguments")
)

func trimMatchingQuotes(s string) string {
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

// HasURLScheme reports whether s starts with or contains a URL scheme.
func HasURLScheme(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(lower, "hogman:")
}

// ClassifyJoinInput detects whether raw is a disallowed seed/custom-scheme URL,
// a valid Pen Lock non-URL join token (<pen>/<code>.<b64>), a malformed Pen
// Lock token, or a legacy unlocked join input.
//
// Returned error messages never echo raw or any secret bytes. Callers receiving
// a non-nil *JoinToken MUST call tok.Zeroize() when finished.
func ClassifyJoinInput(raw string) (kind JoinInputKind, tok *JoinToken, err error) {
	if uerr := RejectDisallowedSeedURL(raw); uerr != nil {
		return JoinInputDisallowedURL, nil, uerr
	}
	trimmed := trimMatchingQuotes(raw)
	if trimmed == "" || HasURLScheme(trimmed) {
		return JoinInputLegacy, nil, nil
	}
	if !looksLikePenLockToken(trimmed) {
		return JoinInputLegacy, nil, nil
	}
	tok, err = ParseJoinToken(trimmed)
	if err != nil {
		return JoinInputInvalidPenLock, nil, fmt.Errorf("invalid Pen Lock join token (%w); check that the full code was copied without spaces or extra punctuation", err)
	}
	if tok.HasSeed() {
		return JoinInputPenLockSeed, tok, nil
	}
	return JoinInputPenLockGroup, tok, nil
}

// RejectDisallowedSeedURL rejects hogman:// custom-scheme URLs and any URL
// carrying a Pen Lock member seed (#m=, member_seed=) or embedded Pen Lock
// token, regardless of whether the input arrived via argv, stdin, prompt, or
// mobile clipboard/deep-link input. Never echoes raw.
func RejectDisallowedSeedURL(raw string) error {
	trimmed := trimMatchingQuotes(raw)
	if !HasURLScheme(trimmed) {
		return nil
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "hogman://") || strings.HasPrefix(lower, "hogman:") {
		return ErrDisallowedHogmanScheme
	}
	if urlCarriesPenLockSeedOrToken(trimmed) {
		return ErrDisallowedSeedURL
	}
	return nil
}

// RejectSeedBearingArgv returns a sentinel error if raw is:
//   - a hogman:// or http(s):// URL attempting to carry a Pen Lock invite or
//     member seed (#m=, member_seed=, or embedded Pen Lock token), or
//   - a seed-bearing (or corrupted 64-byte seed-bearing) Pen Lock token.
//
// Error messages never echo raw or any secret bytes. Seed-less group tokens
// (<pen>/<code>.<32B-rawurl-b64>) and legacy unlocked links/codes return nil.
func RejectSeedBearingArgv(raw string) error {
	if err := RejectDisallowedSeedURL(raw); err != nil {
		return err
	}
	trimmed := trimMatchingQuotes(raw)
	kind, tok, _ := ClassifyJoinInput(trimmed)
	if tok != nil {
		tok.Zeroize()
	}
	switch kind {
	case JoinInputDisallowedURL:
		return ErrDisallowedSeedURL
	case JoinInputPenLockSeed:
		return ErrSeedBearingArgv
	case JoinInputPenLockGroup:
		return nil
	default:
		if looksLikeCorruptedSeedPayload(trimmed) {
			return ErrSeedBearingArgv
		}
		return nil
	}
}

// MayContainSecretInput reports whether raw might carry a secret token or URL
// fragment and therefore must never be echoed back in error output.
func MayContainSecretInput(raw string) bool {
	trimmed := trimMatchingQuotes(raw)
	return looksLikePenLockToken(trimmed) ||
		looksLikeCorruptedSeedPayload(trimmed) ||
		hasLongSecretLikeSuffix(trimmed) ||
		strings.Contains(trimmed, "#") ||
		HasURLScheme(trimmed)
}

// MsgEchoesSecretInput reports whether an error string echoes any secret-bearing
// input so CLI/mobile error wrappers can redact accidental echo.
func MsgEchoesSecretInput(inputs []string, msg string) bool {
	for _, a := range inputs {
		if !MayContainSecretInput(a) {
			continue
		}
		trimmed := trimMatchingQuotes(a)
		if (a != "" && strings.Contains(msg, a)) || (trimmed != "" && strings.Contains(msg, trimmed)) {
			return true
		}
		if idx := strings.LastIndexByte(trimmed, '.'); idx >= 0 && idx+1 < len(trimmed) {
			if suffix := trimmed[idx+1:]; len(suffix) >= 16 && strings.Contains(msg, suffix) {
				return true
			}
		}
	}
	return false
}

// looksLikePenLockToken reports whether trimmed resembles <pen>/<code>.<payload>
// (contains '/' and '.' after '/', without a URL scheme or leading path prefix).
func looksLikePenLockToken(trimmed string) bool {
	if trimmed == "" || HasURLScheme(trimmed) {
		return false
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, ".") ||
		strings.HasPrefix(trimmed, "~") || strings.HasPrefix(trimmed, "-") {
		return false
	}
	pen, rest, ok := strings.Cut(trimmed, "/")
	if !ok || pen == "" || rest == "" {
		return false
	}
	return strings.Contains(rest, ".")
}

// looksLikeCorruptedSeedPayload detects padded, leading-char-typo, or slightly
// corrupted 64-byte (genesis_aum_hash || member_seed) payloads so they still
// fail closed with the seed-bearing rejection error and zero echo.
func looksLikeCorruptedSeedPayload(trimmed string) bool {
	lastSlash := strings.LastIndexByte(trimmed, '/')
	if lastSlash < 0 || lastSlash+1 >= len(trimmed) {
		return false
	}
	rest := trimmed[lastSlash+1:]
	_, payload, ok := strings.Cut(rest, ".")
	if !ok || payload == "" {
		return false
	}
	clean := payload
	if idx := strings.IndexAny(clean, "#? \t\r\n"); idx >= 0 {
		clean = clean[:idx]
	}
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		decoded, err := enc.DecodeString(clean)
		if err == nil {
			n := len(decoded)
			clear(decoded)
			if n == HashSize+ed25519.SeedSize {
				return true
			}
		}
	}
	return false
}

// hasLongSecretLikeSuffix reports whether s ends with a dot-delimited
// base64-like segment of >=40 characters (such as a 32-byte genesis hash or
// 64-byte genesis+member_seed payload, even with typos or leading punctuation).
func hasLongSecretLikeSuffix(s string) bool {
	idx := strings.LastIndexByte(s, '.')
	if idx < 0 || idx+1 >= len(s) {
		return false
	}
	clean := s[idx+1:]
	if cut := strings.IndexAny(clean, "#? \t\r\n"); cut >= 0 {
		clean = clean[:cut]
	}
	clean = strings.TrimRight(clean, "=")
	if len(clean) < 40 {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

// looksLikeEmbeddedPenLockToken reports whether candidate is a real or
// corrupted Pen Lock token embedded in a URL fragment or path without
// false-positiving on ordinary URL paths with file extensions (e.g. /join/index.html).
func looksLikeEmbeddedPenLockToken(candidate string) bool {
	if !looksLikePenLockToken(candidate) {
		return false
	}
	if tok, err := ParseJoinToken(candidate); err == nil {
		tok.Zeroize()
		return true
	}
	return looksLikeCorruptedSeedPayload(candidate) || hasLongSecretLikeSuffix(candidate)
}

func urlCarriesPenLockSeedOrToken(rawURL string) bool {
	if u, err := url.Parse(rawURL); err == nil {
		if queryHasSeedParam(u.Query()) {
			return true
		}
		if u.Fragment != "" {
			if q, err := url.ParseQuery(u.Fragment); err == nil && queryHasSeedParam(q) {
				return true
			}
			if looksLikeEmbeddedPenLockToken(u.Fragment) {
				return true
			}
		}
		pathTrimmed := strings.TrimPrefix(u.Path, "/")
		if looksLikeEmbeddedPenLockToken(pathTrimmed) {
			return true
		}
		if segs := strings.Split(pathTrimmed, "/"); len(segs) >= 2 {
			tail := segs[len(segs)-2] + "/" + segs[len(segs)-1]
			if looksLikeEmbeddedPenLockToken(tail) {
				return true
			}
		}
	}
	// Fallback raw delimiter scan in case malformed percent-encoding defeated url.Parse.
	if _, qPart, ok := strings.Cut(rawURL, "?"); ok {
		qOnly, _, _ := strings.Cut(qPart, "#")
		if rawParamsContainSeed(qOnly) {
			return true
		}
	}
	if _, frag, ok := strings.Cut(rawURL, "#"); ok {
		if rawParamsContainSeed(frag) || looksLikeEmbeddedPenLockToken(frag) {
			return true
		}
	}
	return false
}

func queryHasSeedParam(vals url.Values) bool {
	for k := range vals {
		if isSeedParamKey(k) {
			return true
		}
	}
	return false
}

func rawParamsContainSeed(part string) bool {
	for _, kv := range strings.Split(part, "&") {
		k, _, hasEq := strings.Cut(kv, "=")
		if hasEq && isSeedParamKey(k) {
			return true
		}
	}
	return false
}

func isSeedParamKey(k string) bool {
	return strings.EqualFold(k, "m") || strings.EqualFold(k, "member_seed")
}
