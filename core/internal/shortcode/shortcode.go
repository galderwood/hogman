package shortcode

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	// Alphabet is true 32-symbol lowercase Crockford base32
	// (0-9, a-z excluding i, l, o, u), giving exactly 5 bits per character.
	Alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	// Length is the canonical character length (12 * 5 = 60 bits exact).
	Length = 12

	// PenCodeTokenPrefix is prepended to canonical pen codes on /hogman/v1/redeem.
	PenCodeTokenPrefix = "hmp_"
	// OneTimeCodeTokenPrefix is prepended to canonical one-time short codes on /hogman/v1/redeem.
	OneTimeCodeTokenPrefix = "hmo_"
)

var alphaIndex [256]int8

func init() {
	for i := range alphaIndex {
		alphaIndex[i] = -1
	}
	for i := 0; i < len(Alphabet); i++ {
		alphaIndex[Alphabet[i]] = int8(i)
	}
}

// Generate returns a fresh 12-character canonical Crockford base32 code with
// 60 bits of unbiased entropy from crypto/rand.
func Generate() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate short code: %w", err)
	}
	v := binary.BigEndian.Uint64(buf[:])
	var out [Length]byte
	for i := 0; i < Length; i++ {
		shift := uint(5 * (Length - 1 - i))
		out[i] = Alphabet[(v>>shift)&0x1f]
	}
	return string(out[:]), nil
}

// Canonicalize normalizes a human-entered short code (stripping surrounding
// whitespace and ASCII/Unicode hyphens, lowercasing, and applying Crockford
// confusable decoding o->0, i/l->1) and verifies it is exactly 12 valid
// Crockford base32 symbols.
func Canonicalize(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	var out [Length]byte
	n := 0
	for _, r := range s {
		switch r {
		case '-', '\u2013', '\u2014':
			continue
		}
		if r > 0x7f {
			return "", false
		}
		b := byte(r)
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		switch b {
		case 'o':
			b = '0'
		case 'i', 'l':
			b = '1'
		}
		if alphaIndex[b] < 0 || n >= Length {
			return "", false
		}
		out[n] = b
		n++
	}
	if n != Length {
		return "", false
	}
	return string(out[:]), true
}

// Format groups a canonical 12-character code as xxxx-xxxx-xxxx.
func Format(canonical string) string {
	if len(canonical) != Length {
		return canonical
	}
	return canonical[0:4] + "-" + canonical[4:8] + "-" + canonical[8:12]
}
