package acmeutil

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// AdminHostDomainPrefix is the domain separator for deriving a laptop's
	// deterministic admin-<12-char-base32> DNS label from its Ed25519 pubkey.
	AdminHostDomainPrefix = "hogman-admin-host-v1:"
	// AdminACMEProofDomainPrefix is the domain separator for key-bound admin
	// ACME DNS-01 challenge proofs.
	AdminACMEProofDomainPrefix = "hogman-admin-acme-v1"
	// AdminProofMaxSkewSeconds is the maximum allowed clock skew (in seconds)
	// between verifier time and AdminProof.Timestamp.
	AdminProofMaxSkewSeconds int64 = 300
)

var (
	adminLabelRE = regexp.MustCompile(`^admin-[a-z2-7]{12}$`)
	dnsLabelRE   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	b32NoPad     = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// AdminProof authenticates an ACME DNS-01 challenge operation for a laptop's
// key-bound admin-<id>.<pensParentZone> hostname using the laptop's local
// Ed25519 admin identity keypair.
type AdminProof struct {
	PubKeyB64    string `json:"pubkey_b64"`
	Timestamp    int64  `json:"timestamp"`
	SignatureB64 string `json:"signature_b64"`
}

// ValidAdminLabel reports whether label matches ^admin-[a-z2-7]{12}$ (18 chars).
func ValidAdminLabel(label string) bool {
	return adminLabelRE.MatchString(label)
}

func validDNSLabels(host string, minLabels int) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	parts := strings.Split(host, ".")
	if len(parts) < minLabels {
		return false
	}
	for _, p := range parts {
		if !dnsLabelRE.MatchString(p) {
			return false
		}
	}
	return true
}

// ValidPensParentZone reports whether zone is a normalized lowercase DNS name
// with at least two valid RFC 1123 labels (e.g. pens.hogman.network).
func ValidPensParentZone(zone string) bool {
	return validDNSLabels(zone, 2)
}

// PensParentZone normalizes penZone (lowercase, strip trailing dot), splits at
// the first dot, and returns the remainder only if both the leading pen label
// and remainder are valid DNS names and the remainder has at least 2 labels.
func PensParentZone(penZone string) (string, bool) {
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(penZone)), ".")
	if z == "" || len(z) > 253 {
		return "", false
	}
	first, parent, ok := strings.Cut(z, ".")
	if !ok || !dnsLabelRE.MatchString(first) || !ValidPensParentZone(parent) {
		return "", false
	}
	return parent, true
}

// DeriveAdminLabel deterministically computes "admin-" + lowercase(base32_nopad(
// sha256("hogman-admin-host-v1:" || pubKey)))[:12].
func DeriveAdminLabel(pubKey ed25519.PublicKey) (string, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid Ed25519 public key length %d (want %d)", len(pubKey), ed25519.PublicKeySize)
	}
	h := sha256.New()
	h.Write([]byte(AdminHostDomainPrefix))
	h.Write(pubKey)
	sum := h.Sum(nil)
	encoded := strings.ToLower(b32NoPad.EncodeToString(sum))
	return "admin-" + encoded[:12], nil
}

// AdminFQDN returns "<label>.<pensParentZone(penZone)>" when label matches
// ^admin-[a-z2-7]{12}$ and penZone has a valid pens parent zone, or "" otherwise.
func AdminFQDN(label, penZone string) string {
	if !ValidAdminLabel(label) {
		return ""
	}
	parent, ok := PensParentZone(penZone)
	if !ok {
		return ""
	}
	fqdn := label + "." + parent
	if len(fqdn) > 253 {
		return ""
	}
	return fqdn
}

// AdminURL returns "https://<label>.<pensParentZone(penZone)>/" when valid, or "".
func AdminURL(label, penZone string) string {
	fqdn := AdminFQDN(label, penZone)
	if fqdn == "" {
		return ""
	}
	return "https://" + fqdn + "/"
}

// ParseAdminFQDN validates an exact "<admin-label>.<pensParentZone>" hostname
// (no extra sub-labels) and returns its normalized label and parent zone.
func ParseAdminFQDN(raw string) (label, parentZone string, ok bool) {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if norm == "" || len(norm) > 253 {
		return "", "", false
	}
	label, parentZone, ok = strings.Cut(norm, ".")
	if !ok || !ValidAdminLabel(label) || !ValidPensParentZone(parentZone) {
		return "", "", false
	}
	return label, parentZone, true
}

func validateAdminProofAction(action, value string) error {
	switch action {
	case "set", "delete":
		if value == "" {
			return fmt.Errorf("admin proof value is required for action %q", action)
		}
		return nil
	case "check":
		if value != "" {
			return errors.New("admin proof value must be empty for action \"check\"")
		}
		return nil
	default:
		return fmt.Errorf("unsupported admin proof action %q", action)
	}
}

// CanonicalAdminACMEProofMessage returns the exact UTF-8 payload signed by an
// AdminProof:
//
//	hogman-admin-acme-v1\n<action>\n<challenge_fqdn>\n<value>\n<timestamp>
func CanonicalAdminACMEProofMessage(action, challengeFQDN, value string, timestamp int64) []byte {
	normFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(challengeFQDN)), ".")
	return []byte(AdminACMEProofDomainPrefix + "\n" + action + "\n" + normFQDN + "\n" + value + "\n" + strconv.FormatInt(timestamp, 10))
}

// SignAdminACMEProof constructs a signed AdminProof for action ("set", "delete",
// or "check") over challengeFQDN and value at now.
func SignAdminACMEProof(priv ed25519.PrivateKey, action, challengeFQDN, value string, now time.Time) (*AdminProof, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	if err := validateAdminProofAction(action, value); err != nil {
		return nil, err
	}
	normFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(challengeFQDN)), ".")
	rest, ok := strings.CutPrefix(normFQDN, "_acme-challenge.")
	if !ok {
		return nil, fmt.Errorf("challenge FQDN %q must begin with %q", challengeFQDN, "_acme-challenge.")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("could not derive Ed25519 public key")
	}
	wantLabel, err := DeriveAdminLabel(pub)
	if err != nil {
		return nil, err
	}
	gotLabel, _, valid := ParseAdminFQDN(rest)
	if !valid || gotLabel != wantLabel {
		return nil, fmt.Errorf("challenge FQDN %q does not match admin identity %q", challengeFQDN, wantLabel)
	}
	if now.IsZero() {
		now = time.Now()
	}
	ts := now.Unix()
	msg := CanonicalAdminACMEProofMessage(action, normFQDN, value, ts)
	sig := ed25519.Sign(priv, msg)
	return &AdminProof{
		PubKeyB64:    base64.StdEncoding.EncodeToString(pub),
		Timestamp:    ts,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func decodeStrictStdBase64(raw string, wantLen int, field string) ([]byte, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("invalid %s", field)
	}
	out, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(out) != wantLen {
		return nil, fmt.Errorf("invalid %s", field)
	}
	return out, nil
}

// VerifyAdminACMEProof strictly verifies that proof authorizes action on
// challengeFQDN under pensParentZone at now:
//  1. action is "set", "delete", or "check" with matching value constraints
//  2. pensParentZone is a valid >= 2-label DNS zone
//  3. pubkey_b64 decodes to 32 bytes and signature_b64 decodes to 64 bytes
//  4. challengeFQDN equals exact "_acme-challenge.<derivedLabel>.<pensParentZone>"
//  5. |now.Unix() - proof.Timestamp| <= 300
//  6. ed25519.Verify(pub, canonicalMsg, sig) == true
func VerifyAdminACMEProof(pensParentZone, action, challengeFQDN, value string, proof *AdminProof, now time.Time) error {
	if proof == nil {
		return errors.New("admin_proof is required")
	}
	if err := validateAdminProofAction(action, value); err != nil {
		return err
	}
	normParent := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pensParentZone)), ".")
	if !ValidPensParentZone(normParent) {
		return fmt.Errorf("invalid pens parent zone %q", pensParentZone)
	}
	pubBytes, err := decodeStrictStdBase64(proof.PubKeyB64, ed25519.PublicKeySize, "pubkey_b64")
	if err != nil {
		return err
	}
	sigBytes, err := decodeStrictStdBase64(proof.SignatureB64, ed25519.SignatureSize, "signature_b64")
	if err != nil {
		return err
	}
	pub := ed25519.PublicKey(pubBytes)
	label, err := DeriveAdminLabel(pub)
	if err != nil {
		return err
	}
	normChallenge := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(challengeFQDN)), ".")
	wantChallenge := "_acme-challenge." + label + "." + normParent
	if normChallenge != wantChallenge {
		return fmt.Errorf("challenge FQDN %q does not match key-bound admin host", normChallenge)
	}
	if now.IsZero() {
		now = time.Now()
	}
	skew := now.Unix() - proof.Timestamp
	if skew < -AdminProofMaxSkewSeconds || skew > AdminProofMaxSkewSeconds {
		return errors.New("admin proof timestamp outside allowed skew")
	}
	msg := CanonicalAdminACMEProofMessage(action, normChallenge, value, proof.Timestamp)
	if !ed25519.Verify(pub, msg, sigBytes) {
		return errors.New("invalid admin proof signature")
	}
	return nil
}
