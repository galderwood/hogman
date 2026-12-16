// Package portshare implements the shared wire framing, scope-bound ShareID
// derivation, target specification parsing, and canonical port security policy
// tables for Hogman scoped TCP/UDP game server port shares.
package portshare

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	// MuxPort is the fixed internal WireGuard-only TCP and UDP mux port for
	// scoped game server port shares.
	MuxPort = 41646

	// WireVersion is the only accepted TCP prelude and UDP framing version.
	WireVersion uint8 = 1

	// HeaderSize is the exact byte length of both the TCP prelude and UDP header.
	HeaderSize = 24

	// ShareIDSize is the exact byte length of a canonical scope-bound ShareID.
	ShareIDSize = 16

	// MaxPortsPerShare caps the number of contiguous ports bound to one share.
	MaxPortsPerShare = 4

	// MinSharePort and MaxSharePort bound allowed user-space game ports.
	MinSharePort = 1024
	MaxSharePort = 65535

	// MaxUDPPayload is the strict unfragmented UDP payload ceiling inside
	// Tailscale's 1280B netstack TUN MTU:
	// 1280 - 20 (IPv4) - 8 (UDP) - 24 (Hogman UDP header) = 1228 bytes.
	MaxUDPPayload = 1228

	// MaxFragmentedUDPPayload is the opt-in per-share ceiling (standard
	// Ethernet 1500B MTU minus IPv4+UDP = 1472B, at most 2 IPv4 fragments).
	MaxFragmentedUDPPayload = 1472

	// TCP prelude reply status bytes returned by hostd on TCP :41646.
	TCPStatusOK             byte = 0x00
	TCPStatusDenied         byte = 0x01
	TCPStatusBusy           byte = 0x02
	TCPStatusDirectRequired byte = 0x03

	// Canonical protocol values.
	ProtoTCP    = "tcp"
	ProtoUDP    = "udp"
	ProtoTCPUDP = "tcp+udp"

	// ParentScope is the canonical scope token for parent-pen port shares
	// (disjoint from valid sub-pen slugs, which begin with [a-z]).
	ParentScope = "_"

	// ShareIDDomain is the fixed NUL-terminated domain separator for ShareID.
	ShareIDDomain = "hogman-port-share-id/v1\x00"
)

var (
	// TCPMagic identifies the 24-byte TCP stream prelude on TCP :41646.
	TCPMagic = [2]byte{'H', 'T'}

	// UDPMagic identifies the 24-byte UDP datagram header on UDP :41646.
	UDPMagic = [2]byte{'H', 'U'}

	// ErrInvalidHeader indicates a malformed, truncated, or unsupported wire header.
	ErrInvalidHeader = errors.New("portshare: invalid wire header")

	// ErrPayloadTooLarge indicates a UDP payload exceeded the effective MTU ceiling.
	ErrPayloadTooLarge = errors.New("portshare: UDP payload exceeds MTU ceiling")
)

// TCPPrelude represents the fixed 24-byte TCP stream prelude sent on TCP :41646.
type TCPPrelude struct {
	Version  uint8
	PortIdx  uint8
	Flags    uint8
	ShareID  [ShareIDSize]byte
	Reserved uint32
}

// UDPHeader represents the fixed 24-byte UDP datagram header sent on UDP :41646.
type UDPHeader struct {
	Version uint8
	PortIdx uint8
	Flags   uint8
	ShareID [ShareIDSize]byte
	FlowID  uint32
}

// CanonicalScope returns "_" when subPenSlug is empty, or the normalized
// lowercase sub-pen slug otherwise.
//
// Precondition: callers MUST pass a pre-validated sub-pen slug (empty or a
// valid non-"_" sub-pen slug without NUL bytes). Passing literal "_" is
// indistinguishable from the parent-pen scope; use ComputeShareIDChecked when
// handling untrusted inputs.
func CanonicalScope(subPenSlug string) string {
	s := strings.ToLower(strings.TrimSpace(subPenSlug))
	if s == "" {
		return ParentScope
	}
	return s
}

// CanonicalKey returns the canonical "<scope>/<name>" identifier for a port share.
func CanonicalKey(subPenSlug, name string) string {
	return CanonicalScope(subPenSlug) + "/" + strings.ToLower(strings.TrimSpace(name))
}

// ComputeShareID derives the unified 16-byte scope-bound ShareID shared by TCP
// and UDP framing:
//
//	SHA256("hogman-port-share-id/v1\x00" || canonical_pen_zone || "\x00" ||
//	       canonical_scope || "\x00" || canonical_share_name)[:16]
//
// Precondition: callers MUST pass pre-validated inputs (non-empty penZone
// without NUL bytes or double trailing dots, valid non-"_" subPenSlug, and
// valid port-share name without NUL bytes). Untrusted callers MUST use
// ComputeShareIDChecked instead.
func ComputeShareID(penZone, subPenSlug, name string) [ShareIDSize]byte {
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(penZone), "."))
	scope := CanonicalScope(subPenSlug)
	shareName := strings.ToLower(strings.TrimSpace(name))

	h := sha256.New()
	h.Write([]byte(ShareIDDomain))
	h.Write([]byte(zone))
	h.Write([]byte{0})
	h.Write([]byte(scope))
	h.Write([]byte{0})
	h.Write([]byte(shareName))

	var sum [sha256.Size]byte
	h.Sum(sum[:0])

	var out [ShareIDSize]byte
	copy(out[:], sum[:ShareIDSize])
	return out
}

// ComputeShareIDChecked validates penZone, subPenSlug, and name before
// delegating to ComputeShareID. Rejects empty/malformed/double-trailing-dot
// penZone values, NUL bytes in any field, reserved "_" sub-pen slugs, and
// invalid port-share names.
func ComputeShareIDChecked(penZone, subPenSlug, name string) ([ShareIDSize]byte, error) {
	var zero [ShareIDSize]byte
	if strings.ContainsRune(penZone, 0) || strings.ContainsRune(subPenSlug, 0) || strings.ContainsRune(name, 0) {
		return zero, fmt.Errorf("%w: NUL byte forbidden in ShareID input", ErrInvalidName)
	}
	trimmedZone := strings.TrimSpace(penZone)
	if trimmedZone == "" ||
		strings.HasPrefix(trimmedZone, ".") ||
		strings.HasSuffix(trimmedZone, "..") ||
		strings.Contains(trimmedZone, "..") ||
		strings.ContainsAny(trimmedZone, " \t\r\n/") {
		return zero, fmt.Errorf("%w: invalid pen zone %q", ErrInvalidName, penZone)
	}
	zone := strings.ToLower(strings.TrimSuffix(trimmedZone, "."))
	if zone == "" {
		return zero, fmt.Errorf("%w: invalid pen zone %q", ErrInvalidName, penZone)
	}

	slug := strings.ToLower(strings.TrimSpace(subPenSlug))
	if slug == ParentScope {
		return zero, fmt.Errorf("%w: sub-pen slug cannot be reserved parent scope %q", ErrInvalidName, ParentScope)
	}
	if slug != "" {
		if err := ValidateName(slug); err != nil {
			return zero, err
		}
	}

	shareName := strings.ToLower(strings.TrimSpace(name))
	if slug != "" {
		if err := ValidateName(shareName); err != nil {
			return zero, err
		}
	} else {
		if shareName == "" || strings.HasPrefix(shareName, ".") || strings.HasSuffix(shareName, ".") {
			return zero, fmt.Errorf("%w: invalid port share name %q", ErrInvalidName, name)
		}
		labels := strings.Split(shareName, ".")
		if len(labels) < 1 || len(labels) > 2 {
			return zero, fmt.Errorf("%w: port share name %q must be <name> or <name>.<handle>", ErrInvalidName, name)
		}
		for _, lbl := range labels {
			if err := ValidateName(lbl); err != nil {
				return zero, err
			}
		}
	}

	return ComputeShareID(zone, slug, shareName), nil
}

// NewTCPPrelude constructs a v1 TCPPrelude for shareID and portIdx.
func NewTCPPrelude(shareID [ShareIDSize]byte, portIdx uint8) TCPPrelude {
	return TCPPrelude{
		Version: WireVersion,
		PortIdx: portIdx,
		ShareID: shareID,
	}
}

// EncodeTCPPrelude strictly validates and encodes a 24-byte TCP prelude.
func EncodeTCPPrelude(p TCPPrelude) ([HeaderSize]byte, error) {
	var out [HeaderSize]byte
	if p.Version != WireVersion {
		return out, fmt.Errorf("%w: unsupported version %d", ErrInvalidHeader, p.Version)
	}
	if p.PortIdx >= MaxPortsPerShare {
		return out, fmt.Errorf("%w: port_idx %d out of range 0..%d", ErrInvalidHeader, p.PortIdx, MaxPortsPerShare-1)
	}
	if p.Flags != 0 {
		return out, fmt.Errorf("%w: non-zero flags 0x%02x", ErrInvalidHeader, p.Flags)
	}
	if p.Reserved != 0 {
		return out, fmt.Errorf("%w: non-zero reserved field 0x%08x", ErrInvalidHeader, p.Reserved)
	}
	out[0] = TCPMagic[0]
	out[1] = TCPMagic[1]
	out[2] = (p.Version << 4) | (p.PortIdx & 0x0f)
	out[3] = 0
	copy(out[4:20], p.ShareID[:])
	// Bytes 20..23 remain 0x00000000.
	return out, nil
}

// DecodeTCPPrelude strictly decodes an exact 24-byte TCP prelude.
func DecodeTCPPrelude(raw []byte) (TCPPrelude, error) {
	if len(raw) != HeaderSize {
		return TCPPrelude{}, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidHeader, HeaderSize, len(raw))
	}
	if raw[0] != TCPMagic[0] || raw[1] != TCPMagic[1] {
		return TCPPrelude{}, fmt.Errorf("%w: bad TCP magic", ErrInvalidHeader)
	}
	ver := raw[2] >> 4
	portIdx := raw[2] & 0x0f
	if ver != WireVersion {
		return TCPPrelude{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidHeader, ver)
	}
	if portIdx >= MaxPortsPerShare {
		return TCPPrelude{}, fmt.Errorf("%w: port_idx %d out of range 0..%d", ErrInvalidHeader, portIdx, MaxPortsPerShare-1)
	}
	if raw[3] != 0 {
		return TCPPrelude{}, fmt.Errorf("%w: non-zero flags 0x%02x", ErrInvalidHeader, raw[3])
	}
	reserved := binary.BigEndian.Uint32(raw[20:24])
	if reserved != 0 {
		return TCPPrelude{}, fmt.Errorf("%w: non-zero reserved field 0x%08x", ErrInvalidHeader, reserved)
	}
	var out TCPPrelude
	out.Version = ver
	out.PortIdx = portIdx
	copy(out.ShareID[:], raw[4:20])
	return out, nil
}

// NewUDPHeader constructs a v1 UDPHeader for shareID, portIdx, and flowID.
func NewUDPHeader(shareID [ShareIDSize]byte, portIdx uint8, flowID uint32) UDPHeader {
	return UDPHeader{
		Version: WireVersion,
		PortIdx: portIdx,
		ShareID: shareID,
		FlowID:  flowID,
	}
}

// EncodeUDPHeader strictly validates and encodes a 24-byte UDP datagram header.
func EncodeUDPHeader(h UDPHeader) ([HeaderSize]byte, error) {
	var out [HeaderSize]byte
	if h.Version != WireVersion {
		return out, fmt.Errorf("%w: unsupported version %d", ErrInvalidHeader, h.Version)
	}
	if h.PortIdx >= MaxPortsPerShare {
		return out, fmt.Errorf("%w: port_idx %d out of range 0..%d", ErrInvalidHeader, h.PortIdx, MaxPortsPerShare-1)
	}
	if h.Flags != 0 {
		return out, fmt.Errorf("%w: non-zero flags 0x%02x", ErrInvalidHeader, h.Flags)
	}
	out[0] = UDPMagic[0]
	out[1] = UDPMagic[1]
	out[2] = (h.Version << 4) | (h.PortIdx & 0x0f)
	out[3] = 0
	copy(out[4:20], h.ShareID[:])
	binary.BigEndian.PutUint32(out[20:24], h.FlowID)
	return out, nil
}

// DecodeUDPHeader strictly decodes an exact 24-byte UDP datagram header.
func DecodeUDPHeader(raw []byte) (UDPHeader, error) {
	if len(raw) != HeaderSize {
		return UDPHeader{}, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidHeader, HeaderSize, len(raw))
	}
	if raw[0] != UDPMagic[0] || raw[1] != UDPMagic[1] {
		return UDPHeader{}, fmt.Errorf("%w: bad UDP magic", ErrInvalidHeader)
	}
	ver := raw[2] >> 4
	portIdx := raw[2] & 0x0f
	if ver != WireVersion {
		return UDPHeader{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidHeader, ver)
	}
	if portIdx >= MaxPortsPerShare {
		return UDPHeader{}, fmt.Errorf("%w: port_idx %d out of range 0..%d", ErrInvalidHeader, portIdx, MaxPortsPerShare-1)
	}
	if raw[3] != 0 {
		return UDPHeader{}, fmt.Errorf("%w: non-zero flags 0x%02x", ErrInvalidHeader, raw[3])
	}
	var out UDPHeader
	out.Version = ver
	out.PortIdx = portIdx
	copy(out.ShareID[:], raw[4:20])
	out.FlowID = binary.BigEndian.Uint32(raw[20:24])
	return out, nil
}

// EffectiveMaxUDPPayload returns the enforced UDP payload ceiling for a share.
func EffectiveMaxUDPPayload(allowFragmented bool) int {
	if allowFragmented {
		return MaxFragmentedUDPPayload
	}
	return MaxUDPPayload
}

// EncodeUDPDatagram appends the 24-byte UDP header and payload onto dst[:0]
// after enforcing EffectiveMaxUDPPayload(allowFragmented).
func EncodeUDPDatagram(dst []byte, h UDPHeader, payload []byte, allowFragmented bool) ([]byte, error) {
	limit := EffectiveMaxUDPPayload(allowFragmented)
	if len(payload) > limit {
		return nil, fmt.Errorf("%w: %d bytes exceeds %d-byte limit", ErrPayloadTooLarge, len(payload), limit)
	}
	hdr, err := EncodeUDPHeader(h)
	if err != nil {
		return nil, err
	}
	out := dst[:0]
	out = append(out, hdr[:]...)
	out = append(out, payload...)
	return out, nil
}

// DecodeUDPDatagram validates the 24-byte UDP header and enforces the effective
// payload ceiling, returning the header and a sub-slice referencing datagram's payload.
func DecodeUDPDatagram(datagram []byte, allowFragmented bool) (UDPHeader, []byte, error) {
	if len(datagram) < HeaderSize {
		return UDPHeader{}, nil, fmt.Errorf("%w: datagram too short (%d bytes)", ErrInvalidHeader, len(datagram))
	}
	hdr, err := DecodeUDPHeader(datagram[:HeaderSize])
	if err != nil {
		return UDPHeader{}, nil, err
	}
	payload := datagram[HeaderSize:]
	limit := EffectiveMaxUDPPayload(allowFragmented)
	if len(payload) > limit {
		return UDPHeader{}, nil, fmt.Errorf("%w: %d bytes exceeds %d-byte limit", ErrPayloadTooLarge, len(payload), limit)
	}
	return hdr, payload, nil
}

// NewFlowID generates a cryptographically random uint32 FlowID for a local UDP flow.
func NewFlowID() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("portshare: generate flow id: %w", err)
	}
	return binary.BigEndian.Uint32(b[:]), nil
}
