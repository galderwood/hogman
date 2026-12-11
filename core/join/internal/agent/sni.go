package agent

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"time"
)

const (
	// MaxClientHelloBytes caps the total TLS ClientHello bytes buffered while
	// extracting SNI on a Pen Lock-enabled proxy tunnel.
	MaxClientHelloBytes = 16 << 10

	// SNIPeekTimeout bounds how long the CONNECT proxy waits for a client to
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
	errNotTLSHandshake       = errors.New("penlock/sni: not a TLS handshake record")
	errUnsupportedTLSVersion = errors.New("penlock/sni: unsupported TLS record or ClientHello version")
	errMalformedTLSRecord    = errors.New("penlock/sni: malformed TLS record")
	errNotClientHello        = errors.New("penlock/sni: expected TLS ClientHello handshake message")
	errMalformedClientHello  = errors.New("penlock/sni: malformed TLS ClientHello")
	errClientHelloTooLarge   = errors.New("penlock/sni: TLS ClientHello exceeds 16 KiB limit")
	errMissingSNI            = errors.New("penlock/sni: TLS ClientHello missing server_name (SNI)")
	errDuplicateSNIExtension = errors.New("penlock/sni: duplicate server_name extension")
	errMultipleSNIHostNames  = errors.New("penlock/sni: multiple host_name entries in server_name extension")
	errMalformedSNI          = errors.New("penlock/sni: malformed server_name extension")
	errInvalidSNIHostname    = errors.New("penlock/sni: invalid SNI hostname")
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
		return "", false, errClientHelloTooLarge
	}

	var hsBuf []byte
	var hsTotalLen int
	offset := 0
	for {
		if offset >= len(data) {
			return "", true, nil
		}
		if data[offset] != tlsContentHandshake {
			return "", false, errNotTLSHandshake
		}
		if len(data)-offset < 2 {
			return "", true, nil
		}
		if data[offset+1] != 0x03 {
			return "", false, errUnsupportedTLSVersion
		}
		if len(data)-offset < 3 {
			return "", true, nil
		}
		if data[offset+2] > 0x04 {
			return "", false, errUnsupportedTLSVersion
		}
		if len(data)-offset < tlsRecordHeaderLen {
			return "", true, nil
		}

		recLen := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))
		if recLen == 0 || recLen > tlsRecordMaxPlaintext {
			return "", false, errMalformedTLSRecord
		}
		if offset+tlsRecordHeaderLen+recLen > MaxClientHelloBytes {
			return "", false, errClientHelloTooLarge
		}

		payloadStart := offset + tlsRecordHeaderLen
		if payloadStart+recLen > len(data) {
			avail := data[payloadStart:]
			if len(hsBuf) == 0 && len(avail) >= 1 && avail[0] != tlsHandshakeClientHello {
				return "", false, errNotClientHello
			}
			if hsTotalLen == 0 && len(hsBuf)+len(avail) >= 4 {
				var hdr [4]byte
				n := copy(hdr[:], hsBuf)
				copy(hdr[n:], avail)
				if hdr[0] != tlsHandshakeClientHello {
					return "", false, errNotClientHello
				}
				hsLen := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
				if hsLen == 0 {
					return "", false, errMalformedClientHello
				}
				if 4+hsLen > MaxClientHelloBytes-tlsRecordHeaderLen {
					return "", false, errClientHelloTooLarge
				}
			}
			return "", true, nil
		}

		fragment := data[payloadStart : payloadStart+recLen]
		offset = payloadStart + recLen

		if hsBuf == nil {
			if len(fragment) >= 1 && fragment[0] != tlsHandshakeClientHello {
				return "", false, errNotClientHello
			}
			if len(fragment) >= 4 {
				hsLen := int(fragment[1])<<16 | int(fragment[2])<<8 | int(fragment[3])
				if hsLen == 0 {
					return "", false, errMalformedClientHello
				}
				if 4+hsLen > MaxClientHelloBytes-tlsRecordHeaderLen {
					return "", false, errClientHelloTooLarge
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
			return "", false, errNotClientHello
		}
		if hsTotalLen == 0 && len(hsBuf) >= 4 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if hsLen == 0 {
				return "", false, errMalformedClientHello
			}
			if 4+hsLen > MaxClientHelloBytes-tlsRecordHeaderLen {
				return "", false, errClientHelloTooLarge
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
		return "", false, errMalformedClientHello
	}
	if body[0] != 0x03 || body[1] > 0x04 {
		return "", false, errUnsupportedTLSVersion
	}
	pos := 34

	// legacy_session_id (1-byte len, max 32)
	if pos+1 > len(body) {
		return "", false, errMalformedClientHello
	}
	sessLen := int(body[pos])
	pos++
	if sessLen > 32 || pos+sessLen > len(body) {
		return "", false, errMalformedClientHello
	}
	pos += sessLen

	// cipher_suites (2-byte len, even, >= 2)
	if pos+2 > len(body) {
		return "", false, errMalformedClientHello
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(body) {
		return "", false, errMalformedClientHello
	}
	pos += csLen

	// legacy_compression_methods (1-byte len, >= 1)
	if pos+1 > len(body) {
		return "", false, errMalformedClientHello
	}
	compLen := int(body[pos])
	pos++
	if compLen < 1 || pos+compLen > len(body) {
		return "", false, errMalformedClientHello
	}
	pos += compLen

	// extensions
	if pos == len(body) {
		return "", false, errMissingSNI
	}
	if pos+2 > len(body) {
		return "", false, errMalformedClientHello
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen != len(body) {
		return "", false, errMalformedClientHello
	}

	exts := body[pos : pos+extTotalLen]
	foundSNI := false
	var sni string
	for len(exts) > 0 {
		if len(exts) < 4 {
			return "", false, errMalformedClientHello
		}
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return "", false, errMalformedClientHello
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		if extType == tlsExtServerName {
			if foundSNI {
				return "", false, errDuplicateSNIExtension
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
		return "", false, errMissingSNI
	}
	return sni, false, nil
}

func parseServerNameExtension(extData []byte) (string, error) {
	if len(extData) < 2 {
		return "", errMalformedSNI
	}
	listLen := int(binary.BigEndian.Uint16(extData[0:2]))
	if listLen == 0 || 2+listLen != len(extData) {
		return "", errMalformedSNI
	}
	list := extData[2:]
	hostNames := 0
	var host string
	for len(list) > 0 {
		if len(list) < 3 {
			return "", errMalformedSNI
		}
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen == 0 || nameLen > len(list) {
			return "", errMalformedSNI
		}
		rawName := list[:nameLen]
		list = list[nameLen:]
		if nameType != tlsSNINameTypeHostName {
			return "", errMalformedSNI
		}
		hostNames++
		if hostNames > 1 {
			return "", errMultipleSNIHostNames
		}
		norm, err := validateAndNormalizeSNIHost(rawName)
		if err != nil {
			return "", err
		}
		host = norm
	}
	if hostNames != 1 {
		return "", errMissingSNI
	}
	return host, nil
}

func validateAndNormalizeSNIHost(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 253 {
		return "", errInvalidSNIHostname
	}
	if raw[0] == '.' || raw[len(raw)-1] == '.' {
		return "", errInvalidSNIHostname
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
				return "", errInvalidSNIHostname
			}
			labelLen = 0
		} else if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
			if labelLen == 0 && b == '-' {
				return "", errInvalidSNIHostname
			}
			labelLen++
			if labelLen > 63 {
				return "", errInvalidSNIHostname
			}
		} else {
			return "", errInvalidSNIHostname
		}
		buf[i] = b
		prev = b
	}
	if labelLen == 0 || prev == '-' {
		return "", errInvalidSNIHostname
	}
	s := string(buf)
	if _, err := netip.ParseAddr(s); err == nil {
		return "", errInvalidSNIHostname
	}
	return s, nil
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
			return "", nil, errClientHelloTooLarge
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
				return "", nil, errClientHelloTooLarge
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
