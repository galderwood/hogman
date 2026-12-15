package penlock

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// MemberUIDSize is the exact byte length of a binary RFC 9562 UUIDv7 member UID.
const MemberUIDSize = 16

var (
	// ErrInvalidJoinToken indicates a malformed or disallowed non-URL Pen Lock join token.
	ErrInvalidJoinToken = errors.New("penlock: invalid join token")

	joinCodeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// JoinToken represents a non-URL Pen Lock enrollment token:
//   - Seed-bearing (1-person invite / I-111 re-link):
//     <pen>/<code>.<rawurl-b64(32B genesis_aum_hash || 32B member_seed)>
//   - Server connect token (owner-pinned, HGA-003):
//     <pen>/<code>.<rawurl-b64(32B genesis_aum_hash || 16B owner_member_uid)>
//   - Seed-less (group / personal device code):
//     <pen>/<code>.<rawurl-b64(32B genesis_aum_hash)>
type JoinToken struct {
	Pen            string
	Code           string
	GenesisAUMHash [HashSize]byte
	OwnerMemberUID string // optional canonical lowercase UUIDv7 (16B in 48B server connect token); mutually exclusive with MemberSeed
	MemberSeed     []byte // nil when seed-less; exact 32 bytes when seed-bearing
}

// HasSeed reports whether the token carries a secret 32-byte member_seed.
// Seed-bearing tokens must never be passed via CLI argv or custom-scheme URLs.
func (t *JoinToken) HasSeed() bool {
	return t != nil && len(t.MemberSeed) == ed25519.SeedSize
}

// HasOwnerMemberUID reports whether the token carries a pinned UUIDv7 owner_member_uid.
func (t *JoinToken) HasOwnerMemberUID() bool {
	return t != nil && t.OwnerMemberUID != ""
}

// Zeroize overwrites MemberSeed in memory and clears the slice reference.
func (t *JoinToken) Zeroize() {
	if t == nil {
		return
	}
	clear(t.MemberSeed)
	t.MemberSeed = nil
}

// DeriveMemberKey derives the member's delegated Ed25519 keypair from MemberSeed.
func (t *JoinToken) DeriveMemberKey() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if !t.HasSeed() {
		return nil, nil, fmt.Errorf("%w: token does not carry a member seed", ErrInvalidJoinToken)
	}
	priv := ed25519.NewKeyFromSeed(t.MemberSeed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub, nil
}

func validateTokenPen(pen string) error {
	if len(pen) == 0 || len(pen) > 253 {
		return fmt.Errorf("%w: invalid pen identifier", ErrInvalidJoinToken)
	}
	if strings.HasPrefix(pen, ".") || strings.HasSuffix(pen, ".") {
		return fmt.Errorf("%w: pen identifier must not start or end with '.'", ErrInvalidJoinToken)
	}
	for _, label := range strings.Split(pen, ".") {
		if !dnsLabelRE.MatchString(label) {
			return fmt.Errorf("%w: invalid pen label", ErrInvalidJoinToken)
		}
	}
	return nil
}

func validateTokenCode(code string) error {
	if !joinCodeRE.MatchString(code) {
		return fmt.Errorf("%w: invalid join code", ErrInvalidJoinToken)
	}
	return nil
}

// FormatJoinToken encodes a non-URL Pen Lock join token.
func FormatJoinToken(tok JoinToken) (string, error) {
	if err := validateTokenPen(tok.Pen); err != nil {
		return "", err
	}
	if err := validateTokenCode(tok.Code); err != nil {
		return "", err
	}
	if tok.GenesisAUMHash == ([HashSize]byte{}) {
		return "", fmt.Errorf("%w: genesis_aum_hash must be non-zero", ErrInvalidJoinToken)
	}
	if len(tok.MemberSeed) > 0 && tok.OwnerMemberUID != "" {
		return "", fmt.Errorf("%w: member_seed and owner_member_uid are mutually exclusive", ErrInvalidJoinToken)
	}
	var payload []byte
	switch {
	case tok.OwnerMemberUID != "":
		if err := ValidateUUIDv7(tok.OwnerMemberUID); err != nil {
			return "", fmt.Errorf("%w: invalid owner_member_uid: %v", ErrInvalidJoinToken, err)
		}
		u, err := uuid.Parse(tok.OwnerMemberUID)
		if err != nil {
			return "", fmt.Errorf("%w: parse owner_member_uid: %v", ErrInvalidJoinToken, err)
		}
		buf := make([]byte, HashSize+MemberUIDSize)
		copy(buf[:HashSize], tok.GenesisAUMHash[:])
		copy(buf[HashSize:], u[:])
		payload = buf
	case len(tok.MemberSeed) == 0:
		payload = tok.GenesisAUMHash[:]
	case len(tok.MemberSeed) == ed25519.SeedSize:
		buf := make([]byte, HashSize+ed25519.SeedSize)
		copy(buf[:HashSize], tok.GenesisAUMHash[:])
		copy(buf[HashSize:], tok.MemberSeed)
		defer clear(buf)
		payload = buf
	default:
		return "", fmt.Errorf("%w: member_seed must be empty or %d bytes", ErrInvalidJoinToken, ed25519.SeedSize)
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	return tok.Pen + "/" + tok.Code + "." + encoded, nil
}

// ParseJoinToken strictly parses a non-URL Pen Lock join token.
// It rejects URL schemes (http://, https://, hogman://), fragments (#),
// query strings (?), whitespace, non-canonical base64, and invalid payload lengths.
// Error messages never echo the raw token or member_seed.
func ParseJoinToken(raw string) (*JoinToken, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty token", ErrInvalidJoinToken)
	}
	lower := strings.ToLower(raw)
	if strings.Contains(raw, "://") ||
		strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(lower, "hogman:") {
		return nil, fmt.Errorf("%w: URL schemes are forbidden in Pen Lock join tokens", ErrInvalidJoinToken)
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b == 0x7f || b == '#' || b == '?' || b == '@' || b == '%' || b == '\\' || b == ':' {
			return nil, fmt.Errorf("%w: disallowed character in join token", ErrInvalidJoinToken)
		}
	}
	if strings.Count(raw, "/") != 1 {
		return nil, fmt.Errorf("%w: expected <pen>/<code>.<payload>", ErrInvalidJoinToken)
	}
	pen, rest, _ := strings.Cut(raw, "/")
	if err := validateTokenPen(pen); err != nil {
		return nil, err
	}
	if strings.Count(rest, ".") != 1 {
		return nil, fmt.Errorf("%w: expected <code>.<payload>", ErrInvalidJoinToken)
	}
	code, payloadB64, _ := strings.Cut(rest, ".")
	if err := validateTokenCode(code); err != nil {
		return nil, err
	}
	if payloadB64 == "" || strings.ContainsRune(payloadB64, '=') {
		return nil, fmt.Errorf("%w: payload must be unpadded rawurl-base64", ErrInvalidJoinToken)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 payload", ErrInvalidJoinToken)
	}
	// Reject any non-canonical encoding (e.g. unexpected characters ignored by decoder).
	if base64.RawURLEncoding.EncodeToString(decoded) != payloadB64 {
		clear(decoded)
		return nil, fmt.Errorf("%w: non-canonical base64 payload", ErrInvalidJoinToken)
	}

	tok := &JoinToken{
		Pen:  pen,
		Code: code,
	}
	switch len(decoded) {
	case HashSize:
		copy(tok.GenesisAUMHash[:], decoded[:HashSize])
	case HashSize + MemberUIDSize:
		copy(tok.GenesisAUMHash[:], decoded[:HashSize])
		u, uerr := uuid.FromBytes(decoded[HashSize:])
		if uerr != nil || ValidateUUIDv7(u.String()) != nil {
			clear(decoded)
			return nil, fmt.Errorf("%w: pinned owner_member_uid must be RFC 9562 UUIDv7", ErrInvalidJoinToken)
		}
		tok.OwnerMemberUID = u.String()
	case HashSize + ed25519.SeedSize:
		copy(tok.GenesisAUMHash[:], decoded[:HashSize])
		tok.MemberSeed = make([]byte, ed25519.SeedSize)
		copy(tok.MemberSeed, decoded[HashSize:])
	default:
		clear(decoded)
		return nil, fmt.Errorf("%w: decoded payload length must be 32, 48, or 64 bytes (got %d)", ErrInvalidJoinToken, len(decoded))
	}
	clear(decoded)

	if tok.GenesisAUMHash == ([HashSize]byte{}) {
		tok.Zeroize()
		return nil, fmt.Errorf("%w: genesis_aum_hash must be non-zero", ErrInvalidJoinToken)
	}
	return tok, nil
}

// HashInviteToken returns the lowercase hex SHA-256 digest of a trimmed invite
// code/token matching hogman-control's POST /api/pen-lock/invite-bundle wire format.
func HashInviteToken(rawToken string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	return hex.EncodeToString(sum[:])
}

// ValidateTokenHash checks that h is a 64-character lowercase hex digest.
func ValidateTokenHash(h string) error {
	if len(h) != 64 {
		return fmt.Errorf("%w: token_hash must be 64 lowercase hex chars", ErrInvalidSchema)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w: token_hash must be 64 lowercase hex chars", ErrInvalidSchema)
		}
	}
	return nil
}
