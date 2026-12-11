package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const (
	errSeedBearingArgvMsg = "refusing seed-bearing Pen Lock invite token in command arguments (argv exposes secrets to process lists and shell history).\n" +
		"  Run 'hogman join' interactively (input hidden) or pipe it via 'hogman join --link-stdin'."

	errDisallowedSeedURLMsg = "refusing URL carrying a Pen Lock invite or member seed: locked-pen invites are never URLs.\n" +
		"  Run 'hogman join' interactively (input hidden) or pipe the non-URL token via 'hogman join --link-stdin'."

	errDisallowedHogmanSchemeMsg = "refusing hogman:// URL: Pen Lock invites are non-URL tokens, never custom-scheme URLs.\n" +
		"  Run 'hogman join' interactively (input hidden) or pipe the token via 'hogman join --link-stdin'."
)

// ClassifyJoinInput detects whether raw is a Pen Lock non-URL join token
// (<pen>/<code>.<b64>) and parses it via penlock.ParseJoinToken.
//
// Legacy unlocked inputs (https://... URLs, bare <pen>/<code> codes without
// a dot-delimited payload, or unrelated words) return (false, nil, nil) so
// legacy unlocked join behavior stays untouched.
//
// Malformed Pen Lock tokens (containing '/' followed by '.' after '/', without
// a URL scheme) return (true, nil, err) without ever echoing raw or any secret.
func ClassifyJoinInput(raw string) (isPenLock bool, tok *penlock.JoinToken, err error) {
	trimmed := link.TrimMatchingQuotes(raw)
	if trimmed == "" || hasURLScheme(trimmed) {
		return false, nil, nil
	}
	if !looksLikePenLockToken(trimmed) {
		return false, nil, nil
	}
	tok, err = penlock.ParseJoinToken(trimmed)
	if err != nil {
		return true, nil, clierr.Errorf("invalid Pen Lock join token (%v); check that the full code was copied without spaces or extra punctuation", err)
	}
	return true, tok, nil
}

// RejectSeedBearingArgv returns a *clierr.UsageError (exit code 2) if raw is:
//   - a seed-bearing Pen Lock token (<pen>/<code>.<64B-rawurl-b64>), or
//   - a hogman:// or http(s):// URL attempting to carry a Pen Lock invite or
//     member seed (#m=, member_seed=, or embedded Pen Lock token).
//
// Error messages never echo raw or any secret bytes. Seed-less group tokens
// (<pen>/<code>.<32B-rawurl-b64>) and legacy unlocked links/codes return nil.
func RejectSeedBearingArgv(raw string) error {
	if err := RejectDisallowedSeedURL(raw); err != nil {
		return err
	}
	trimmed := link.TrimMatchingQuotes(raw)
	isPenLock, tok, err := ClassifyJoinInput(trimmed)
	if !isPenLock {
		if looksLikeCorruptedSeedPayload(trimmed) {
			return usageErrorf("%s", errSeedBearingArgvMsg)
		}
		return nil
	}
	if tok != nil {
		hasSeed := tok.HasSeed()
		tok.Zeroize()
		if hasSeed {
			return usageErrorf("%s", errSeedBearingArgvMsg)
		}
		return nil
	}
	if err != nil && looksLikeCorruptedSeedPayload(trimmed) {
		return usageErrorf("%s", errSeedBearingArgvMsg)
	}
	return nil
}

// RejectDisallowedSeedURL rejects hogman:// custom-scheme URLs and any URL
// carrying a Pen Lock member seed (#m=, member_seed=) or embedded Pen Lock
// token, regardless of whether the input arrived via argv, stdin, or prompt.
// Never echoes raw.
func RejectDisallowedSeedURL(raw string) error {
	trimmed := link.TrimMatchingQuotes(raw)
	if !hasURLScheme(trimmed) {
		return nil
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "hogman://") || strings.HasPrefix(lower, "hogman:") {
		return usageErrorf("%s", errDisallowedHogmanSchemeMsg)
	}
	if urlCarriesPenLockSeedOrToken(trimmed) {
		return usageErrorf("%s", errDisallowedSeedURLMsg)
	}
	return nil
}

func hasURLScheme(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(lower, "hogman:")
}

// looksLikePenLockToken reports whether trimmed resembles <pen>/<code>.<payload>
// (contains '/' and '.' after '/', without a URL scheme or leading path prefix).
func looksLikePenLockToken(trimmed string) bool {
	if trimmed == "" || hasURLScheme(trimmed) {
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
// fail closed with the seed-bearing argv rejection message and zero echo.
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
	// Strip accidental trailing fragment/query/padding before measuring decoded size.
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
			if n == penlock.HashSize+ed25519.SeedSize {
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
// false-positiving on ordinary URL paths with file extensions (e.g. /join/index.html) (M5).
func looksLikeEmbeddedPenLockToken(candidate string) bool {
	if !looksLikePenLockToken(candidate) {
		return false
	}
	if tok, err := penlock.ParseJoinToken(candidate); err == nil {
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

// mayContainSecretArg reports whether an argument might carry a secret token
// or URL fragment and therefore must never be echoed back in error output (M5).
func mayContainSecretArg(raw string) bool {
	trimmed := link.TrimMatchingQuotes(raw)
	return looksLikePenLockToken(trimmed) ||
		looksLikeCorruptedSeedPayload(trimmed) ||
		hasLongSecretLikeSuffix(trimmed) ||
		strings.Contains(trimmed, "#") ||
		hasURLScheme(trimmed)
}

// msgEchoesSecretArg reports whether a Cobra/pflag error string contains any
// secret-bearing CLI argument so runCLI never echoes secrets on flag typos.
func msgEchoesSecretArg(args []string, msg string) bool {
	for _, a := range args {
		if !mayContainSecretArg(a) {
			continue
		}
		trimmed := link.TrimMatchingQuotes(a)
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

// joinPenLock executes the non-URL Pen Lock join ceremony:
//   - Never opens or constructs a browser URL containing secrets.
//   - For seed-bearing tokens (<pen>/<code>.<64B>), fetches the strictly scoped
//     pre-mesh bootstrap bundle via POST /hogman/v1/pen-lock/bootstrap, verifies
//     the MemberDelegation binds the local member_seed public key to the pen,
//     redeems the invite, and stages 0600 member_priv.key + pending_penlock_join.json
//     so agent.Run pins genesis_aum_hash and submits SigRotation NKS + DeviceAttestation.
//   - For seed-less group tokens (<pen>/<code>.<32B>), stages pending_penlock_join.json
//     with genesis_aum_hash so agent.Run enforces non-first genesis pinning.
func joinPenLock(tok *penlock.JoinToken, o options, u *ui.UI) error {
	client, err := penapi.ControlClient(o.controlCA)
	if err != nil {
		if tok != nil {
			tok.Zeroize()
		}
		return err
	}
	return joinPenLockWithClient(tok, client, o, u)
}

func joinPenLockWithClient(tok *penlock.JoinToken, client *http.Client, o options, u *ui.UI) error {
	if tok == nil {
		return errorf("invalid Pen Lock join token")
	}
	defer tok.Zeroize()

	l, err := link.ParseWithGateDomain(tok.Pen+"/"+tok.Code, o.gateDomain)
	if err != nil {
		return errorf("invalid Pen Lock join token pen/code: %v", err)
	}
	u.Step("Checking the network at %s", l.Host)
	checkSpin := u.Spin("Checking %s", l.Host)
	n, err := penapi.FetchNetwork(client, l.Host)
	checkSpin.Stop()
	if err != nil {
		return err
	}
	u.Note("network: %s (Pen Lock pinned)", n.Zone)

	pending := &agent.PendingPenLockJoin{
		PenZone:        n.Zone,
		GenesisAUMHash: hex.EncodeToString(tok.GenesisAUMHash[:]),
	}
	var memberPriv ed25519.PrivateKey
	defer func() {
		if len(memberPriv) > 0 {
			clear(memberPriv)
		}
	}()

	// M-4: defer BootstrapPreMesh into acquireKey (after --dry-run, already-enrolled
	// check, and confirmPenLockOwnerKeyDestruction) so cancelling or dry-running
	// never consumes the single-use invite_penlock_bundles row.
	if tok.HasSeed() {
		l.IsPenCode = false
		memberSeed := tok.MemberSeed
		defer clear(memberSeed[:])
		tokCode := tok.Code
		bootstrapped := false
		o.preparePenLockBootstrap = func(opts *options) error {
			if bootstrapped {
				return nil
			}
			u.Step("Fetching Pen Lock pre-mesh bootstrap bundle")
			bctx, bcancel := context.WithTimeout(context.Background(), 20*time.Second)
			bundle, berr := penlockrt.BootstrapPreMesh(bctx, client, l.Host, tokCode)
			bcancel()
			if berr != nil {
				return errorf("Pen Lock pre-mesh bootstrap failed: %v", berr)
			}
			if bundle.PenZone != n.Zone {
				return errorf("Pen Lock bootstrap zone mismatch (%s != %s)", bundle.PenZone, n.Zone)
			}
			delRaw, err := base64.StdEncoding.DecodeString(bundle.MemberDelegation)
			if err != nil {
				return errorf("Pen Lock bootstrap returned malformed delegation")
			}
			del, err := penlock.DecodeMemberDelegation(delRaw)
			if err != nil {
				return errorf("Pen Lock bootstrap delegation schema error: %v", err)
			}
			priv := ed25519.NewKeyFromSeed(memberSeed[:])
			memberPub := priv.Public().(ed25519.PublicKey)
			if del.PenZone != n.Zone || del.MemberID != bundle.MemberUID || del.Handle != bundle.Handle || !bytes.Equal(del.MemberPubKey, memberPub) {
				clear(priv)
				return errorf("Pen Lock bootstrap delegation does not match this invite token")
			}
			memberPriv = priv
			pending.MemberUID = bundle.MemberUID
			pending.Handle = bundle.Handle
			pending.SigCredential = bundle.SigCredential
			pending.MemberDelegation = bundle.MemberDelegation
			if opts != nil {
				opts.handle = bundle.Handle
			}
			bootstrapped = true
			return nil
		}
	}

	o.stagePenLock = func(dir string) error {
		if len(memberPriv) > 0 {
			if err := penlockrt.SaveMemberPrivateKey(dir, memberPriv); err != nil {
				return err
			}
		}
		return agent.SavePendingPenLockJoin(dir, pending)
	}
	return joinAlongside(l, n, client, o, "the pen's own small connection (Pen Lock verified): HTTPS to the pen and nothing else", u)
}
