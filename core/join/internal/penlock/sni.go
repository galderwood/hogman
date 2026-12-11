package penlock

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"time"
)

const (
	// MaxClientHelloBytes caps the total TLS ClientHello bytes buffered while
	// extracting SNI on a Pen Lock-enabled proxy tunnel.
	MaxClientHelloBytes = 16 << 10

	// SNIPeekTimeout bounds how long a TLS SNI proxy waits for a client to
	// deliver a complete TLS ClientHello before failing closed.
	SNIPeekTimeout = 5 * time.Second
)

const (
	tlsRecordHeaderLen      = 5
	tlsRecordMaxPlaintext   = 16384
	tlsContentHandshake     = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsSNINameTypeHostName  = 0x00
)

var (
	// ErrNotTLSHandshake indicates the stream does not begin with a TLS handshake record.
	ErrNotTLSHandshake = errors.New("penlock/sni: not a TLS handshake record")

	// ErrUnsupportedTLSVersion indicates an unsupported TLS record or ClientHello version.
	ErrUnsupportedTLSVersion = errors.New("penlock/sni: unsupported TLS record or ClientHello version")

	// ErrMalformedTLSRecord indicates a structurally invalid TLS record header or length.
	ErrMalformedTLSRecord = errors.New("penlock/sni: malformed TLS record")

	// ErrNotClientHello indicates the first TLS handshake message is not a ClientHello.
	ErrNotClientHello = errors.New("penlock/sni: expected TLS ClientHello handshake message")

	// ErrMalformedClientHello indicates a truncated or malformed TLS ClientHello body.
	ErrMalformedClientHello = errors.New("penlock/sni: malformed TLS ClientHello")

	// ErrClientHelloTooLarge indicates the TLS ClientHello exceeds MaxClientHelloBytes.
	ErrClientHelloTooLarge = errors.New("penlock/sni: TLS ClientHello exceeds 16 KiB limit")

	// ErrSNIRequired indicates a TLS ClientHello without a server_name (SNI) extension.
	ErrSNIRequired = errors.New("penlock/sni: TLS ClientHello missing server_name (SNI)")

	// ErrDuplicateSNIExtension indicates more than one server_name extension in a ClientHello.
	ErrDuplicateSNIExtension = errors.New("penlock/sni: duplicate server_name extension")

	// ErrMultipleSNIHostNames indicates more than one host_name entry in server_name.
	ErrMultipleSNIHostNames = errors.New("penlock/sni: multiple host_name entries in server_name extension")

	// ErrMalformedSNI indicates a malformed server_name extension payload.
	ErrMalformedSNI = errors.New("penlock/sni: malformed server_name extension")

	// ErrInvalidSNIHostname indicates an SNI host_name that fails strict hostname validation.
	ErrInvalidSNIHostname = errors.New("penlock/sni: invalid SNI hostname")

	// ErrSNIMismatch indicates the parsed ClientHello SNI does not match the expected host.
	ErrSNIMismatch = errors.New("penlock/sni: TLS ClientHello SNI does not match expected host")
)

// ParseClientHelloSNI parses a TLS record stream containing a ClientHello
// (including multi-record TLS fragmentation up to MaxClientHelloBytes) and
// extracts its single normalized lowercase ASCII SNI host_name.
//
// When more bytes are required to finish the ClientHello within the 16 KiB cap,
// it returns ("", true, nil). Any protocol violation, non-TLS input, missing
// SNI, duplicate server_name extension, multiple host_name entries, or invalid
// hostname fails closed with a non-nil error.
func ParseClientHelloSNI(data []byte) (sni string, needMore bool, err error) {
	if len(data) == 0 {
		return "", true, nil
	}
	if len(data) > MaxClientHelloBytes {
		return "", false, ErrClientHelloTooLarge
	}

	var hsBuf []byte
	var hsTotalLen int
	offset := 0
	for {
		if offset >= len(data) {
			return "", true, nil
		}
		if data[offset] != tlsContentHandshake {
			return "", false, ErrNotTLSHandshake
		}
		if len(data)-offset < 2 {
			return "", true, nil
		}
		if data[offset+1] != 0x03 {
			return "", false, ErrUnsupportedTLSVersion
		}
		if len(data)-offset < 3 {
			return "", true, nil
		}
		if data[offset+2] > 0x04 {
			return "", false, ErrUnsupportedTLSVersion
		}
		if len(data)-offset < tlsRecordHeaderLen {
			return "", true, nil
		}

		recLen := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))
		if recLen == 0 || recLen > tlsRecordMaxPlaintext {
			return "", false, ErrMalformedTLSRecord
		}
		if offset+tlsRecordHeaderLen+recLen > MaxClientHelloBytes {
			return "", false, ErrClientHelloTooLarge
		}

		payloadStart := offset + tlsRecordHeaderLen
		if payloadStart+recLen > len(data) {
			avail := data[payloadStart:]
			if len(hsBuf) == 0 && len(avail) >= 1 && avail[0] != tlsHandshakeClientHello {
				return "", false, ErrNotClientHello
			}
			if hsTotalLen == 0 && len(hsBuf)+len(avail) >= 4 {
				var hdr [4]byte
				n := copy(hdr[:], hsBuf)
				copy(hdr[n:], avail)
				if hdr[0] != tlsHandshakeClientHello {
					return "", false, ErrNotClientHello
				}
				hsLen := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
				if hsLen == 0 {
					return "", false, ErrMalformedClientHello
				}
				if 4+hsLen > MaxClientHelloBytes-tlsRecordHeaderLen {
					return "", false, ErrClientHelloTooLarge
				}
			}
			return "", true, nil
		}

		fragment := data[payloadStart : payloadStart+recLen]
		offset = payloadStart + recLen

		if hsBuf == nil {
			if len(fragment) >= 1 && fragment[0] != tlsHandshakeClientHello {
				return "", false, ErrNotClientHello
			}
			if len(fragment) >= 4 {
				hsLen := int(fragment[1])<<16 | int(fragment[2])<<8 | int(fragment[3])
				if hsLen == 0 {
					return "", false, ErrMalformedClientHello
				}
				if 4+hsLen > MaxClientHelloBytes-tlsRecordHeaderLen {
					return "", false, ErrClientHelloTooLarge
				}
				hsTotalLen = 4 + hsLen
				if len(fragment) >= hsTotalLen {
					return parseClientHelloBody(fragment[4:hsTotalLen])
				}
			}
			hsBuf = make([]byte, len(fragment))
			copy(hsBuf, fragment)
			continue
		}

		hsBuf = append(hsBuf, fragment...)
		if len(hsBuf) >= 1 && hsBuf[0] != tlsHandshakeClientHello {
			return "", false, ErrNotClientHello
		}
		if hsTotalLen == 0 && len(hsBuf) >= 4 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if hsLen == 0 {
				return "", false, ErrMalformedClientHello
			}
			if 4+hsLen > MaxClientHelloBytes-tlsRecordHeaderLen {
				return "", false, ErrClientHelloTooLarge
			}
			hsTotalLen = 4 + hsLen
		}
		if hsTotalLen > 0 && len(hsBuf) >= hsTotalLen {
			return parseClientHelloBody(hsBuf[4:hsTotalLen])
		}
	}
}

func parseClientHelloBody(body []byte) (string, bool, error) {
	// legacy_version (2) + random (32)
	if len(body) < 34 {
		return "", false, ErrMalformedClientHello
	}
	if body[0] != 0x03 || body[1] > 0x04 {
		return "", false, ErrUnsupportedTLSVersion
	}
	pos := 34

	// legacy_session_id (1-byte len, max 32)
	if pos+1 > len(body) {
		return "", false, ErrMalformedClientHello
	}
	sessLen := int(body[pos])
	pos++
	if sessLen > 32 || pos+sessLen > len(body) {
		return "", false, ErrMalformedClientHello
	}
	pos += sessLen

	// cipher_suites (2-byte len, even, >= 2)
	if pos+2 > len(body) {
		return "", false, ErrMalformedClientHello
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(body) {
		return "", false, ErrMalformedClientHello
	}
	pos += csLen

	// legacy_compression_methods (1-byte len, >= 1)
	if pos+1 > len(body) {
		return "", false, ErrMalformedClientHello
	}
	compLen := int(body[pos])
	pos++
	if compLen < 1 || pos+compLen > len(body) {
		return "", false, ErrMalformedClientHello
	}
	pos += compLen

	// extensions
	if pos == len(body) {
		return "", false, ErrSNIRequired
	}
	if pos+2 > len(body) {
		return "", false, ErrMalformedClientHello
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen != len(body) {
		return "", false, ErrMalformedClientHello
	}

	exts := body[pos : pos+extTotalLen]
	foundSNI := false
	var sni string
	for len(exts) > 0 {
		if len(exts) < 4 {
			return "", false, ErrMalformedClientHello
		}
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return "", false, ErrMalformedClientHello
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		if extType == tlsExtServerName {
			if foundSNI {
				return "", false, ErrDuplicateSNIExtension
			}
			foundSNI = true
			name, err := parseServerNameExtension(extData)
			if err != nil {
				return "", false, err
			}
			sni = name
		}
	}
	if !foundSNI {
		return "", false, ErrSNIRequired
	}
	return sni, false, nil
}

func parseServerNameExtension(extData []byte) (string, error) {
	if len(extData) < 2 {
		return "", ErrMalformedSNI
	}
	listLen := int(binary.BigEndian.Uint16(extData[0:2]))
	if listLen == 0 || 2+listLen != len(extData) {
		return "", ErrMalformedSNI
	}
	list := extData[2:]
	hostNames := 0
	var host string
	for len(list) > 0 {
		if len(list) < 3 {
			return "", ErrMalformedSNI
		}
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen == 0 || nameLen > len(list) {
			return "", ErrMalformedSNI
		}
		rawName := list[:nameLen]
		list = list[nameLen:]
		if nameType != tlsSNINameTypeHostName {
			return "", ErrMalformedSNI
		}
		hostNames++
		if hostNames > 1 {
			return "", ErrMultipleSNIHostNames
		}
		norm, err := validateAndNormalizeSNIHost(rawName)
		if err != nil {
			return "", err
		}
		host = norm
	}
	if hostNames != 1 {
		return "", ErrSNIRequired
	}
	return host, nil
}

func validateAndNormalizeSNIHost(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 253 {
		return "", ErrInvalidSNIHostname
	}
	if raw[0] == '.' || raw[len(raw)-1] == '.' {
		return "", ErrInvalidSNIHostname
	}
	buf := make([]byte, len(raw))
	labelLen := 0
	var prev byte
	for i, b := range raw {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b == '.' {
			if labelLen == 0 || prev == '-' {
				return "", ErrInvalidSNIHostname
			}
			labelLen = 0
		} else if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
			if labelLen == 0 && b == '-' {
				return "", ErrInvalidSNIHostname
			}
			labelLen++
			if labelLen > 63 {
				return "", ErrInvalidSNIHostname
			}
		} else {
			return "", ErrInvalidSNIHostname
		}
		buf[i] = b
		prev = b
	}
	if labelLen == 0 || prev == '-' {
		return "", ErrInvalidSNIHostname
	}
	s := string(buf)
	if _, err := netip.ParseAddr(s); err == nil {
		return "", ErrInvalidSNIHostname
	}
	return s, nil
}

// MatchSNIHost checks that a parsed SNI hostname matches expectedHost
// (case-insensitive, stripping a single trailing dot on expectedHost),
// returning ErrSNIMismatch on any mismatch or empty host.
func MatchSNIHost(sni, expectedHost string) error {
	want := strings.ToLower(strings.TrimSuffix(expectedHost, "."))
	if sni == "" || want == "" || !strings.EqualFold(sni, want) {
		return ErrSNIMismatch
	}
	return nil
}

// PeekClientHelloSNI reads from r with a bounded SNIPeekTimeout deadline (up to
// MaxClientHelloBytes) until ParseClientHelloSNI extracts the SNI or rejects
// the stream, clears the deadline, and returns the exact untouched bytes read
// so the proxy can replay them verbatim to the upstream TLS server.
func PeekClientHelloSNI(r io.Reader, setDeadline func(time.Time) error) (sni string, buffered []byte, err error) {
	if r == nil {
		return "", nil, errors.New("penlock/sni: nil reader")
	}
	if setDeadline != nil {
		if err := setDeadline(time.Now().Add(SNIPeekTimeout)); err != nil {
			return "", nil, err
		}
		defer func() { _ = setDeadline(time.Time{}) }()
	}

	buf := make([]byte, 0, 512)
	var tmp [4096]byte
	zeroReads := 0
	for {
		remaining := MaxClientHelloBytes - len(buf)
		if remaining <= 0 {
			return "", nil, ErrClientHelloTooLarge
		}
		chunk := tmp[:]
		if len(chunk) > remaining {
			chunk = chunk[:remaining]
		}
		n, rerr := r.Read(chunk)
		if n > 0 {
			zeroReads = 0
			buf = append(buf, chunk[:n]...)
			parsed, needMore, perr := ParseClientHelloSNI(buf)
			if perr != nil {
				return "", nil, perr
			}
			if !needMore {
				return parsed, buf, nil
			}
			if len(buf) >= MaxClientHelloBytes {
				return "", nil, ErrClientHelloTooLarge
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return "", nil, io.ErrUnexpectedEOF
			}
			return "", nil, rerr
		}
		if n == 0 {
			zeroReads++
			if zeroReads >= 16 {
				return "", nil, io.ErrNoProgress
			}
		}
	}
}
