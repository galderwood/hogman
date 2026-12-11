package penlock

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/iotest"
	"time"
)

func buildTestClientHelloRecord(extensions []byte) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02)
	body = append(body, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	if extensions != nil {
		body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
		body = append(body, extensions...)
	}

	var hs []byte
	hs = append(hs, tlsHandshakeClientHello)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, tlsContentHandshake, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func buildTestSNIExt(entries ...struct {
	typ  byte
	name string
}) []byte {
	var list []byte
	for _, e := range entries {
		list = append(list, e.typ)
		list = binary.BigEndian.AppendUint16(list, uint16(len(e.name)))
		list = append(list, []byte(e.name)...)
	}
	var extData []byte
	extData = binary.BigEndian.AppendUint16(extData, uint16(len(list)))
	extData = append(extData, list...)

	var ext []byte
	ext = binary.BigEndian.AppendUint16(ext, tlsExtServerName)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(extData)))
	ext = append(ext, extData...)
	return ext
}

func captureTestClientHello(t *testing.T, serverName string, minVer, maxVer uint16) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		defer c2.Close()
		var buf [MaxClientHelloBytes]byte
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf[:])
		out := make([]byte, n)
		copy(out, buf[:n])
		helloCh <- out
	}()

	tc := tls.Client(c1, &tls.Config{
		ServerName:         serverName,
		MinVersion:         minVer,
		MaxVersion:         maxVer,
		InsecureSkipVerify: true,
	})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tc.Handshake()
	_ = tc.Close()

	hello := <-helloCh
	if len(hello) == 0 {
		t.Fatalf("captured empty ClientHello for %q", serverName)
	}
	return hello
}

func TestParsePeekAndMatchClientHelloSNI(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		minVer uint16
		maxVer uint16
		host   string
	}{
		{name: "tls12", minVer: tls.VersionTLS12, maxVer: tls.VersionTLS12, host: "app.demo.example.test"},
		{name: "tls13", minVer: tls.VersionTLS13, maxVer: tls.VersionTLS13, host: "home.demo.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := captureTestClientHello(t, tc.host, tc.minVer, tc.maxVer)
			got, needMore, err := ParseClientHelloSNI(raw)
			if err != nil || needMore || got != tc.host {
				t.Fatalf("ParseClientHelloSNI = (%q, %v, %v), want (%q, false, nil)", got, needMore, err, tc.host)
			}
			got2, buffered, err := PeekClientHelloSNI(iotest.OneByteReader(bytes.NewReader(raw)), nil)
			if err != nil || got2 != tc.host || !bytes.Equal(buffered, raw) {
				t.Fatalf("PeekClientHelloSNI = (%q, len=%d, %v)", got2, len(buffered), err)
			}
			if err := MatchSNIHost(got2, tc.host+"."); err != nil {
				t.Fatalf("MatchSNIHost trailing dot: %v", err)
			}
			if err := MatchSNIHost(got2, "other.demo.example.test"); !errors.Is(err, ErrSNIMismatch) {
				t.Fatalf("MatchSNIHost mismatch = %v, want ErrSNIMismatch", err)
			}
		})
	}

	sniOne := buildTestSNIExt(struct {
		typ  byte
		name string
	}{0x00, "app.demo.example.test"})
	sniTwo := buildTestSNIExt(
		struct {
			typ  byte
			name string
		}{0x00, "app.demo.example.test"},
		struct {
			typ  byte
			name string
		}{0x00, "evil.demo.example.test"},
	)

	errCases := []struct {
		name string
		raw  []byte
		want error
	}{
		{name: "non_tls", raw: []byte("GET / HTTP/1.1\r\n\r\n"), want: ErrNotTLSHandshake},
		{name: "missing_extensions", raw: buildTestClientHelloRecord(nil), want: ErrSNIRequired},
		{name: "missing_sni", raw: buildTestClientHelloRecord([]byte{}), want: ErrSNIRequired},
		{name: "duplicate_sni_ext", raw: buildTestClientHelloRecord(append(append([]byte(nil), sniOne...), sniOne...)), want: ErrDuplicateSNIExtension},
		{name: "multiple_host_names", raw: buildTestClientHelloRecord(sniTwo), want: ErrMultipleSNIHostNames},
		{name: "ip_literal_sni", raw: buildTestClientHelloRecord(buildTestSNIExt(struct {
			typ  byte
			name string
		}{0x00, "100.64.0.10"})), want: ErrInvalidSNIHostname},
		{name: "oversized", raw: make([]byte, MaxClientHelloBytes+1), want: ErrClientHelloTooLarge},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			sni, needMore, err := ParseClientHelloSNI(tc.raw)
			if !errors.Is(err, tc.want) || needMore || sni != "" {
				t.Fatalf("%s: got (%q, %v, %v), want error %v", tc.name, sni, needMore, err, tc.want)
			}
		})
	}

	if err := MatchSNIHost("", "app.demo.example.test"); !errors.Is(err, ErrSNIMismatch) {
		t.Fatalf("MatchSNIHost(empty) = %v, want ErrSNIMismatch", err)
	}
	if err := MatchSNIHost("app.demo.example.test", ""); !errors.Is(err, ErrSNIMismatch) {
		t.Fatalf("MatchSNIHost(empty want) = %v, want ErrSNIMismatch", err)
	}
}
