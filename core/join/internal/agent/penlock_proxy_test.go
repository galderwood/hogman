package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func captureRealClientHello(t *testing.T, serverName string, minVer, maxVer uint16) []byte {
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

const (
	testTLSContentHandshake     = 0x16
	testTLSHandshakeClientHello = 0x01
	testTLSExtServerName        = 0x0000
)

func buildCustomClientHelloRecord(extensions []byte) []byte {
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session_id len 0
	body = append(body, 0x00, 0x02) // cipher_suites len 2
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00) // compression methods [null]
	if extensions != nil {
		body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
		body = append(body, extensions...)
	}

	var hs []byte
	hs = append(hs, testTLSHandshakeClientHello)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, testTLSContentHandshake, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func buildSNIExt(entries ...struct {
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
	ext = binary.BigEndian.AppendUint16(ext, testTLSExtServerName)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(extData)))
	ext = append(ext, extData...)
	return ext
}

func fragmentTLSHandshakeRecord(singleRecord []byte, chunkSizes ...int) []byte {
	hs := singleRecord[5:]
	var out []byte
	pos := 0
	for i, sz := range chunkSizes {
		if pos >= len(hs) {
			break
		}
		end := pos + sz
		if i == len(chunkSizes)-1 || end > len(hs) {
			end = len(hs)
		}
		frag := hs[pos:end]
		out = append(out, testTLSContentHandshake, 0x03, 0x01)
		out = binary.BigEndian.AppendUint16(out, uint16(len(frag)))
		out = append(out, frag...)
		pos = end
	}
	if pos < len(hs) {
		frag := hs[pos:]
		out = append(out, testTLSContentHandshake, 0x03, 0x01)
		out = binary.BigEndian.AppendUint16(out, uint16(len(frag)))
		out = append(out, frag...)
	}
	return out
}

func TestParseAndPeekClientHelloSNI(t *testing.T) {
	t.Parallel()

	// 1. Real TLS 1.2 and TLS 1.3 ClientHellos from Go crypto/tls.
	for _, tc := range []struct {
		name   string
		minVer uint16
		maxVer uint16
		host   string
	}{
		{name: "tls12", minVer: tls.VersionTLS12, maxVer: tls.VersionTLS12, host: "app.bobo.hogman"},
		{name: "tls13", minVer: tls.VersionTLS13, maxVer: tls.VersionTLS13, host: "home.bobo.hogman"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := captureRealClientHello(t, tc.host, tc.minVer, tc.maxVer)
			got, needMore, err := ParseClientHelloSNI(raw)
			if err != nil || needMore || got != tc.host {
				t.Fatalf("ParseClientHelloSNI(%s) = (%q, %v, %v), want (%q, false, nil)", tc.name, got, needMore, err, tc.host)
			}

			// Multi-record fragmentation (including split mid-handshake-header).
			frag := fragmentTLSHandshakeRecord(raw, 2, 17, 64)
			var deadlines []time.Time
			got2, buffered, err := PeekClientHelloSNI(iotest.OneByteReader(bytes.NewReader(frag)), func(dl time.Time) error {
				deadlines = append(deadlines, dl)
				return nil
			})
			if err != nil || got2 != tc.host {
				t.Fatalf("PeekClientHelloSNI(fragmented %s) = (%q, %v), want (%q, nil)", tc.name, got2, err, tc.host)
			}
			if !bytes.Equal(buffered, frag) {
				t.Fatalf("PeekClientHelloSNI mutated buffered bytes: got %d want %d", len(buffered), len(frag))
			}
			if len(deadlines) != 2 || deadlines[0].IsZero() || !deadlines[1].IsZero() {
				t.Fatalf("unexpected deadline lifecycle: %v", deadlines)
			}
		})
	}

	// 2. Uppercase SNI normalized to lowercase.
	upperRec := buildCustomClientHelloRecord(buildSNIExt(struct {
		typ  byte
		name string
	}{0x00, "APP.Bobo.Hogman"}))
	if got, needMore, err := ParseClientHelloSNI(upperRec); err != nil || needMore || got != "app.bobo.hogman" {
		t.Fatalf("uppercase SNI = (%q, %v, %v), want (\"app.bobo.hogman\", false, nil)", got, needMore, err)
	}

	// 3. Trailing TLS record (e.g., ChangeCipherSpec) after complete ClientHello is preserved verbatim.
	withCCS := append(append([]byte(nil), upperRec...), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	if got, buffered, err := PeekClientHelloSNI(bytes.NewReader(withCCS), nil); err != nil || got != "app.bobo.hogman" || !bytes.Equal(buffered, withCCS) {
		t.Fatalf("pipelined CCS: got=(%q, len=%d, err=%v)", got, len(buffered), err)
	}

	// 4. Negative cases that MUST fail closed.
	sniOne := buildSNIExt(struct {
		typ  byte
		name string
	}{0x00, "app.bobo.hogman"})
	sniTwo := buildSNIExt(
		struct {
			typ  byte
			name string
		}{0x00, "app.bobo.hogman"},
		struct {
			typ  byte
			name string
		}{0x00, "evil.bobo.hogman"},
	)
	sniUnknownType := buildSNIExt(struct {
		typ  byte
		name string
	}{0x01, "app.bobo.hogman"})

	// Oversized (>16 KiB) declared in record header and buffer.
	oversizedBuf := make([]byte, MaxClientHelloBytes+1)
	oversizedBuf[0] = testTLSContentHandshake
	oversizedBuf[1] = 0x03
	oversizedBuf[2] = 0x01

	oversizedRecHdr := []byte{testTLSContentHandshake, 0x03, 0x01, 0x40, 0x00, testTLSHandshakeClientHello, 0x00, 0x00, 0x30}

	// Non-ClientHello handshake message (ServerHello 0x02).
	serverHello := append([]byte(nil), upperRec...)
	serverHello[5] = 0x02

	badCases := []struct {
		name string
		raw  []byte
	}{
		{name: "plaintext_http", raw: []byte("GET / HTTP/1.1\r\nHost: app.bobo.hogman\r\n\r\n")},
		{name: "missing_extensions", raw: buildCustomClientHelloRecord(nil)},
		{name: "empty_extensions_missing_sni", raw: buildCustomClientHelloRecord([]byte{})},
		{name: "duplicate_server_name_ext", raw: buildCustomClientHelloRecord(append(append([]byte(nil), sniOne...), sniOne...))},
		{name: "multiple_host_name_entries", raw: buildCustomClientHelloRecord(sniTwo)},
		{name: "unknown_sni_name_type", raw: buildCustomClientHelloRecord(sniUnknownType)},
		{name: "trailing_dot_sni", raw: buildCustomClientHelloRecord(buildSNIExt(struct {
			typ  byte
			name string
		}{0x00, "app.bobo.hogman."}))},
		{name: "nul_byte_sni", raw: buildCustomClientHelloRecord(buildSNIExt(struct {
			typ  byte
			name string
		}{0x00, "app\x00.bobo.hogman"}))},
		{name: "whitespace_sni", raw: buildCustomClientHelloRecord(buildSNIExt(struct {
			typ  byte
			name string
		}{0x00, "app .bobo.hogman"}))},
		{name: "ipv4_literal_sni", raw: buildCustomClientHelloRecord(buildSNIExt(struct {
			typ  byte
			name string
		}{0x00, "100.64.0.10"}))},
		{name: "oversized_buffer", raw: oversizedBuf},
		{name: "oversized_record_header", raw: oversizedRecHdr},
		{name: "server_hello_not_client_hello", raw: serverHello},
		{name: "zero_length_tls_record", raw: []byte{testTLSContentHandshake, 0x03, 0x01, 0x00, 0x00}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			sni, needMore, err := ParseClientHelloSNI(tc.raw)
			if err == nil || needMore || sni != "" {
				t.Fatalf("%s: ParseClientHelloSNI = (%q, %v, %v), want error", tc.name, sni, needMore, err)
			}
		})
	}

	// 5. Truncated ClientHello hits EOF in PeekClientHelloSNI.
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(upperRec[:len(upperRec)-5]), nil); err == nil {
		t.Fatal("expected error on truncated ClientHello EOF")
	}
}

func FuzzParseClientHelloSNI(f *testing.F) {
	valid := buildCustomClientHelloRecord(buildSNIExt(struct {
		typ  byte
		name string
	}{0x00, "app.bobo.hogman"}))
	f.Add(valid)
	f.Add(fragmentTLSHandshakeRecord(valid, 2, 11, 29))
	f.Add(buildCustomClientHelloRecord(nil))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		sni, needMore, err := ParseClientHelloSNI(data)
		if err != nil {
			if needMore || sni != "" {
				t.Fatalf("error returned with needMore=%v sni=%q", needMore, sni)
			}
			return
		}
		if needMore {
			if sni != "" {
				t.Fatalf("needMore=true with non-empty sni=%q", sni)
			}
			return
		}
		if sni == "" || sni != strings.ToLower(sni) || strings.HasSuffix(sni, ".") || strings.HasPrefix(sni, ".") {
			t.Fatalf("invalid normalized SNI %q", sni)
		}
		if _, parseErr := netip.ParseAddr(sni); parseErr == nil {
			t.Fatalf("IP literal accepted as SNI: %q", sni)
		}
		for i := 0; i < len(sni); i++ {
			b := sni[i]
			if b <= 0x20 || b >= 0x7f {
				t.Fatalf("non-printable/non-ASCII byte 0x%02x in SNI %q", b, sni)
			}
		}
	})
}

func TestUniquePeerIPForNodeKeyInvariants(t *testing.T) {
	t.Parallel()
	srvKey := key.NewNode().Public()
	srvPub := mustAgentNodePub32(t, srvKey)
	otherKey := key.NewNode().Public()
	selfKey := key.NewNode().Public()

	prefixSlice := func(pfxs ...string) *views.Slice[netip.Prefix] {
		out := make([]netip.Prefix, 0, len(pfxs))
		for _, s := range pfxs {
			out = append(out, netip.MustParsePrefix(s))
		}
		v := views.SliceOf(out)
		return &v
	}

	// Valid IPv4-only server peer.
	stOK := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey: {
				PublicKey:    srvKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
				AllowedIPs:   prefixSlice("100.64.0.20/32"),
			},
		},
	}
	if ip, err := UniquePeerIPForNodeKey(stOK, srvPub); err != nil || ip != netip.MustParseAddr("100.64.0.20") {
		t.Fatalf("UniquePeerIPForNodeKey = (%v, %v), want 100.64.0.20", ip, err)
	}

	// Valid dual-stack Headscale peer.
	stDual := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey: {
				PublicKey:    srvKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:115c:a1e0::20")},
				AllowedIPs:   prefixSlice("100.64.0.20/32", "fd7a:115c:a1e0::20/128"),
			},
		},
	}
	if ip, err := UniquePeerIPForNodeKey(stDual, srvPub); err != nil || ip != netip.MustParseAddr("100.64.0.20") {
		t.Fatalf("dual-stack UniquePeerIPForNodeKey = (%v, %v), want 100.64.0.20", ip, err)
	}

	// Reject overlapping subnet route on another peer.
	stOverlap := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey:   {PublicKey: srvKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")}, AllowedIPs: prefixSlice("100.64.0.20/32")},
			otherKey: {PublicKey: otherKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.21")}, AllowedIPs: prefixSlice("100.64.0.0/24")},
		},
	}
	if _, err := UniquePeerIPForNodeKey(stOverlap, srvPub); err == nil {
		t.Fatal("expected error on overlapping subnet route")
	}

	// Reject target peer with extra /32.
	stExtra := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey: {PublicKey: srvKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")}, AllowedIPs: prefixSlice("100.64.0.20/32", "100.64.0.22/32")},
		},
	}
	if _, err := UniquePeerIPForNodeKey(stExtra, srvPub); err == nil {
		t.Fatal("expected error on extra /32 AllowedIPs")
	}

	// Reject target matching self key.
	if _, err := UniquePeerIPForNodeKey(stOK, mustAgentNodePub32(t, selfKey)); err == nil {
		t.Fatal("expected error when target matches self")
	}

	// Reject nil AllowedIPs fail-closed (H2).
	stNilAllowed := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey: {PublicKey: srvKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")}},
		},
	}
	if _, err := UniquePeerIPForNodeKey(stNilAllowed, srvPub); err == nil {
		t.Fatal("expected error when target peer has nil AllowedIPs (H2)")
	}
}

type stubSiteResolver struct {
	locked  bool
	corePub [penlock.PubKeySize]byte
	fn      func(fqdn string, nowUnix int64) (verify.SiteResolution, error)
}

func (s *stubSiteResolver) IsLocked() bool { return s.locked }
func (s *stubSiteResolver) CoreNodePubKey() [penlock.PubKeySize]byte {
	return s.corePub
}
func (s *stubSiteResolver) ResolveVerifiedSite(fqdn string, nowUnix int64) (verify.SiteResolution, error) {
	if s.fn == nil {
		return verify.SiteResolution{}, verify.ErrSiteNotFound
	}
	return s.fn(fqdn, nowUnix)
}

func mustAgentNodePub32(t *testing.T, k key.NodePublic) [penlock.PubKeySize]byte {
	t.Helper()
	if k.IsZero() {
		t.Fatal("zero NodePublic")
	}
	return penlock.NodePublicBytes(k)
}

func generateSelfSignedTLSConfig(t *testing.T, dnsNames ...string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}}, pool
}

func TestLockedPenProxySiteAttestationAndSNI(t *testing.T) {
	t.Parallel()

	const zone = "bobo.hogman"
	const now int64 = 1760000000

	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID, _, err := penlock.KeyIDFromEd25519Public(ownerPub)
	if err != nil {
		t.Fatal(err)
	}
	var stateID [penlock.StateIDSize]byte
	var head [penlock.HashSize]byte
	copy(stateID[:], []byte("fedcba9876543210"))
	head[0] = 0x77

	coreKey := key.NewNode().Public()
	corePub := mustAgentNodePub32(t, coreKey)
	appSrvKey := key.NewNode().Public()
	appSrvPub := mustAgentNodePub32(t, appSrvKey)
	unsharedSrvKey := key.NewNode().Public()
	unsharedSrvPub := mustAgentNodePub32(t, unsharedSrvKey)
	memberID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}

	snap := verify.AuthoritySnapshot{
		PenZone:    zone,
		TKAStateID: stateID,
		Head:       head,
		Genesis:    head,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			keyID: ownerPub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]verify.ChainEntry{
			head: {Hash: head, Height: 1, AddedKeyIDs: [][penlock.PubKeySize]byte{keyID}},
		},
		CoreNodePubKey: corePub,
	}
	rev := verify.NewRevocationState()

	appSrvDevRaw, err := penlock.SignDeviceAttestation(ownerPriv, penlock.DeviceAttestation{
		PenZone:    zone,
		TKAStateID: stateID[:],
		NodePubKey: appSrvPub[:],
		MemberID:   memberID.String(),
		Handle:     "alice",
		Kind:       penlock.KindServer,
		RoleEpoch:  1,
		TKAHead:    head[:],
		IssuedAt:   now - 60,
		ExpiresAt:  now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	appSiteRaw, err := penlock.SignSiteAttestation(ownerPriv, penlock.SiteAttestation{
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "app." + zone,
		NodePubKey: appSrvPub[:],
		MemberID:   memberID.String(),
		SiteSeq:    1,
		TKAHead:    head[:],
		IssuedAt:   now - 60,
		ExpiresAt:  now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	tombstoneRaw, err := penlock.SignSiteAttestation(ownerPriv, penlock.SiteAttestation{
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "gone." + zone,
		NodePubKey: []byte{},
		MemberID:   memberID.String(),
		SiteSeq:    2,
		TKAHead:    head[:],
		IssuedAt:   now - 60,
		ExpiresAt:  now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	unsharedSiteRaw, err := penlock.SignSiteAttestation(ownerPriv, penlock.SiteAttestation{
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "gone." + zone,
		NodePubKey: unsharedSrvPub[:],
		MemberID:   memberID.String(),
		SiteSeq:    1,
		TKAHead:    head[:],
		IssuedAt:   now - 60,
		ExpiresAt:  now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	siteByFQDN := map[string][][]byte{
		"app." + zone:  {appSiteRaw},
		"gone." + zone: {unsharedSiteRaw, tombstoneRaw},
	}
	devByNode := map[[penlock.PubKeySize]byte][]byte{
		appSrvPub: appSrvDevRaw,
	}

	// Start two real TLS servers: one for verified app server (100.64.0.20),
	// one for verified core (100.64.0.1), plus a poisoned-DNS trap listener.
	appTLSCfg, appPool := generateSelfSignedTLSConfig(t, "app."+zone)
	homeTLSCfg, homePool := generateSelfSignedTLSConfig(t, "home."+zone)

	var appUpstreamBytes atomic.Int64
	appLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer appLn.Close()
	appSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "verified-app-ok")
	})}
	go func() {
		_ = appSrv.Serve(tls.NewListener(&countingListener{Listener: appLn, rxBytes: &appUpstreamBytes}, appTLSCfg))
	}()
	defer appSrv.Close()

	var homeUpstreamBytes atomic.Int64
	homeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer homeLn.Close()
	homeSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "verified-home-ok")
	})}
	go func() {
		_ = homeSrv.Serve(tls.NewListener(&countingListener{Listener: homeLn, rxBytes: &homeUpstreamBytes}, homeTLSCfg))
	}()
	defer homeSrv.Close()

	prefixSlice := func(s string) *views.Slice[netip.Prefix] {
		v := views.SliceOf([]netip.Prefix{netip.MustParsePrefix(s)})
		return &v
	}
	netmapStatus := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				AllowedIPs:   prefixSlice("100.64.0.1/32"),
			},
			appSrvKey: {
				PublicKey:    appSrvKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
				AllowedIPs:   prefixSlice("100.64.0.20/32"),
			},
		},
	}

	var dnsCalls atomic.Int32
	var dialMu sync.Mutex
	var dialTargets []string

	cfg := &state.AgentConfig{Zone: zone, DNSServer: "100.64.0.1"}
	a := New(cfg, nil)
	a.Now = func() time.Time { return time.Unix(now, 0) }
	// Poisoned DNS always returns attacker IP 100.64.0.99 — must NEVER be consulted!
	a.LookupDNS = func(context.Context, string) ([]string, error) {
		dnsCalls.Add(1)
		return []string{"100.64.0.99"}, nil
	}
	a.PeerIPByNodeKey = func(_ context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
		return UniquePeerIPForNodeKey(netmapStatus, nodePub)
	}
	a.PenLock = &stubSiteResolver{
		locked:  true,
		corePub: corePub,
		fn: func(fqdn string, nowUnix int64) (verify.SiteResolution, error) {
			return verify.ResolveSiteWithDevice(snap, rev, fqdn, siteByFQDN[fqdn], devByNode, 0, nowUnix, now-120)
		},
	}
	a.DialMesh = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialTargets = append(dialTargets, addr)
		dialMu.Unlock()
		switch addr {
		case "100.64.0.20:443":
			return (&net.Dialer{}).DialContext(ctx, network, appLn.Addr().String())
		case "100.64.0.1:443":
			return (&net.Dialer{}).DialContext(ctx, network, homeLn.Addr().String())
		default:
			t.Errorf("unexpected DialMesh target %q", addr)
			return nil, errors.New("unexpected mesh target")
		}
	}

	proxySrv := httptest.NewServer(a)
	defer proxySrv.Close()
	pu, _ := url.Parse(proxySrv.URL)

	// 1. Refuse raw IP literals, *.nodes.<zone>, outside-zone, bare zone, unattested/unshared sites -> 403.
	for _, target := range []string{
		"100.64.0.20:443",
		"100.64.0.1:443",
		"[::ffff:100.64.0.20]:443",
		"alice-srv.nodes." + zone + ":443",
		"nodes." + zone + ":443",
		"example.com:443",
		zone + ":443",
		"unknown." + zone + ":443",
		"gone." + zone + ":443",
		"sub.home." + zone + ":443",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, target, nil)
		req.Host = target
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CONNECT %s: status=%d body=%q, want 403", target, rec.Code, rec.Body.String())
		}
	}

	// 2. Refuse plain HTTP absolute proxy requests -> 403.
	httpClient := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(pu)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, rawURL := range []string{"http://app." + zone + "/", "http://home." + zone + "/"} {
		resp, err := httpClient.Get(rawURL)
		if err != nil {
			t.Fatalf("GET %s: %v", rawURL, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("plain HTTP %s: status=%d, want 403", rawURL, resp.StatusCode)
		}
	}

	dialMu.Lock()
	refusedDials := len(dialTargets)
	dialMu.Unlock()
	if refusedDials != 0 {
		t.Fatalf("unexpected mesh dials on refused targets: %d", refusedDials)
	}

	// 3. Verified <app>.<zone> HTTPS CONNECT succeeds over real TLS 1.3 and TLS 1.2!
	for _, ver := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		c := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(pu),
				TLSClientConfig: &tls.Config{
					RootCAs:    appPool,
					MinVersion: ver,
					MaxVersion: ver,
				},
			},
		}
		resp, err := c.Get("https://app." + zone + "/")
		if err != nil {
			t.Fatalf("verified app TLS 0x%x GET: %v", ver, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "verified-app-ok" {
			t.Fatalf("verified app TLS 0x%x: status=%d body=%q", ver, resp.StatusCode, string(body))
		}
	}

	// 4. Verified home.<zone> HTTPS CONNECT routes strictly via CoreNodePubKey!
	homeClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: homePool},
		},
	}
	resp, err := homeClient.Get("https://home." + zone + "/")
	if err != nil {
		t.Fatalf("verified home GET: %v", err)
	}
	hBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(hBody) != "verified-home-ok" {
		t.Fatalf("verified home: status=%d body=%q", resp.StatusCode, string(hBody))
	}

	// 5. Mismatched SNI & plaintext on BOTH <app>.<zone> and home.<zone> MUST send ZERO bytes to upstream!
	verifyZeroBytesOnBadTunnel := func(t *testing.T, connectHost string, payload []byte, counter *atomic.Int64) {
		t.Helper()
		before := counter.Load()
		rawConn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

		if _, err := io.WriteString(rawConn, "CONNECT "+connectHost+":443 HTTP/1.1\r\nHost: "+connectHost+":443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT %s status=%d, want 200 before SNI peek", connectHost, resp.StatusCode)
		}
		if _, err := rawConn.Write(payload); err != nil {
			t.Fatal(err)
		}
		// Proxy must close tunnel without forwarding any bytes to upstream.
		var scratch [64]byte
		n, rerr := br.Read(scratch[:])
		if n != 0 || rerr == nil {
			t.Fatalf("CONNECT %s bad payload: expected immediate close, got n=%d err=%v", connectHost, n, rerr)
		}
		time.Sleep(30 * time.Millisecond)
		if after := counter.Load(); after != before {
			t.Fatalf("CONNECT %s bad payload forwarded %d bytes to upstream (want ZERO)", connectHost, after-before)
		}
	}

	wrongAppHello := captureRealClientHello(t, "other."+zone, tls.VersionTLS12, tls.VersionTLS13)
	wrongHomeHello := captureRealClientHello(t, "app."+zone, tls.VersionTLS12, tls.VersionTLS13)
	noSNIHello := buildCustomClientHelloRecord([]byte{})

	verifyZeroBytesOnBadTunnel(t, "app."+zone, wrongAppHello, &appUpstreamBytes)
	verifyZeroBytesOnBadTunnel(t, "app."+zone, noSNIHello, &appUpstreamBytes)
	verifyZeroBytesOnBadTunnel(t, "app."+zone, []byte("GET / HTTP/1.1\r\nHost: app."+zone+"\r\n\r\n"), &appUpstreamBytes)
	verifyZeroBytesOnBadTunnel(t, "home."+zone, wrongHomeHello, &homeUpstreamBytes)
	verifyZeroBytesOnBadTunnel(t, "home."+zone, []byte("GET / HTTP/1.1\r\nHost: home."+zone+"\r\n\r\n"), &homeUpstreamBytes)

	// 6. Poisoned LookupDNS was NEVER called during locked-pen operation.
	if dnsCalls.Load() != 0 {
		t.Fatalf("LookupDNS was called %d times on locked pen, want 0", dnsCalls.Load())
	}

	// 7. RevLogGap / ClockUnsynced map to 503 Service Unavailable.
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "revlog_gap", err: verify.ErrRevLogGap},
		{name: "clock_unsynced", err: verify.ErrClockUnsynced},
	} {
		a503 := New(cfg, nil)
		a503.PeerIPByNodeKey = a.PeerIPByNodeKey
		a503.DialMesh = a.DialMesh
		a503.PenLock = &stubSiteResolver{
			locked:  true,
			corePub: corePub,
			fn:      func(string, int64) (verify.SiteResolution, error) { return verify.SiteResolution{}, tc.err },
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, "app."+zone+":443", nil)
		req.Host = "app." + zone + ":443"
		a503.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: status=%d, want 503", tc.name, rec.Code)
		}
	}

	// 8. CoreNodePubKey mismatch in netmap fails closed for home.<zone> (403).
	wrongCorePub := mustAgentNodePub32(t, key.NewNode().Public())
	aBadCore := New(cfg, nil)
	aBadCore.PeerIPByNodeKey = a.PeerIPByNodeKey
	aBadCore.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("DialMesh must not be called when CoreNodePubKey mismatches netmap")
		return nil, errors.New("should not dial")
	}
	aBadCore.PenLock = &stubSiteResolver{locked: true, corePub: wrongCorePub}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "home."+zone+":443", nil)
	req.Host = "home." + zone + ":443"
	aBadCore.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched CoreNodePubKey for home: status=%d, want 403", rec.Code)
	}

	// 9. Explicit refusal of ErrRevoked, ErrServerDeviceMismatch, ErrCoreNodeForbidden (and defense-in-depth corePub result).
	for _, tc := range []struct {
		name string
		res  verify.SiteResolution
		err  error
	}{
		{name: "revoked", err: verify.ErrRevoked},
		{name: "server_device_mismatch", err: verify.ErrServerDeviceMismatch},
		{name: "core_node_forbidden_err", err: verify.ErrCoreNodeForbidden},
		{name: "resolver_returned_core_pubkey", res: verify.SiteResolution{FQDN: "app." + zone, NodePubKey: corePub}},
	} {
		aDeny := New(cfg, nil)
		aDeny.PeerIPByNodeKey = a.PeerIPByNodeKey
		aDeny.DialMesh = func(context.Context, string, string) (net.Conn, error) {
			t.Fatalf("%s: DialMesh must not be called", tc.name)
			return nil, errors.New("should not dial")
		}
		aDeny.PenLock = &stubSiteResolver{
			locked:  true,
			corePub: corePub,
			fn:      func(string, int64) (verify.SiteResolution, error) { return tc.res, tc.err },
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, "app."+zone+":443", nil)
		req.Host = "app." + zone + ":443"
		aDeny.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: status=%d, want 403", tc.name, rec.Code)
		}
	}

	// 10. Unlocked PenLock leaves legacy proxy behavior 100% untouched.
	aUnlocked := New(cfg, nil)
	aUnlocked.PenLock = &stubSiteResolver{locked: false, corePub: corePub}
	aUnlocked.LookupDNS = func(context.Context, string) ([]string, error) { return []string{"100.64.0.55"}, nil }
	recFwd := httptest.NewRecorder()
	aUnlocked.ServeHTTP(recFwd, httptest.NewRequest(http.MethodGet, "http://app."+zone+"/hi", nil))
	if recFwd.Code != http.StatusPermanentRedirect || recFwd.Header().Get("Location") != "https://app."+zone+"/hi" {
		t.Fatalf("unlocked plain HTTP redirect: code=%d loc=%q", recFwd.Code, recFwd.Header().Get("Location"))
	}
}

type countingListener struct {
	net.Listener
	rxBytes *atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: c, rxBytes: l.rxBytes}, nil
}

type countingConn struct {
	net.Conn
	rxBytes *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func TestLockedPenProxyH2StartupGateSNIBeforeDialAndPostDialSwap(t *testing.T) {
	t.Parallel()
	const zone = "bobo.hogman"
	corePub := mustAgentNodePub32(t, key.NewNode().Public())
	appPub := mustAgentNodePub32(t, key.NewNode().Public())

	// 1. Startup gate (H2): even when PenLock.IsLocked() is still false (pending
	//    non-first join), SetPenLockGatePending(true) returns 503 on CONNECT,
	//    forward, and Dial without touching DNS or DialMesh.
	var dialCount atomic.Int32
	cfg := &state.AgentConfig{Zone: zone, DNSServer: "100.64.0.1"}
	aGate := New(cfg, nil)
	aGate.SetPenLockGatePending(true)
	aGate.LookupDNS = func(context.Context, string) ([]string, error) {
		t.Error("LookupDNS must not be called while penLockGatePending is true")
		return []string{"100.64.0.20"}, nil
	}
	aGate.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		dialCount.Add(1)
		return nil, errors.New("should not dial")
	}

	recConn := httptest.NewRecorder()
	reqConn := httptest.NewRequest(http.MethodConnect, "app."+zone+":443", nil)
	reqConn.Host = "app." + zone + ":443"
	aGate.ServeHTTP(recConn, reqConn)
	if recConn.Code != http.StatusServiceUnavailable {
		t.Fatalf("gated CONNECT status=%d, want 503 (H2)", recConn.Code)
	}
	recFwd := httptest.NewRecorder()
	reqFwd := httptest.NewRequest(http.MethodGet, "http://app."+zone+"/", nil)
	aGate.ServeHTTP(recFwd, reqFwd)
	if recFwd.Code != http.StatusServiceUnavailable {
		t.Fatalf("gated forward status=%d, want 503 (H2)", recFwd.Code)
	}
	if _, err := aGate.Dial(context.Background(), "app."+zone+":443"); !errors.Is(err, errLockedNotReady) {
		t.Fatalf("gated Dial err=%v, want errLockedNotReady (H2)", err)
	}
	if dialCount.Load() != 0 {
		t.Fatalf("gated DialMesh called %d times, want 0", dialCount.Load())
	}

	// 2. SNI peek runs BEFORE DialMesh (mismatched SNI opens ZERO upstream dials, H2),
	//    and post-DialMesh IP swap closes the connection before writing ClientHello (H2).
	var upstreamRx atomic.Int64
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aerr := upLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [1024]byte
				n, _ := conn.Read(buf[:])
				upstreamRx.Add(int64(n))
			}(c)
		}
	}()

	var peerCalls atomic.Int32
	var meshDials atomic.Int32
	var swapIPOnPostDial atomic.Bool
	a := New(cfg, nil)
	a.PenLock = &stubSiteResolver{
		locked:  true,
		corePub: corePub,
		fn: func(fqdn string, _ int64) (verify.SiteResolution, error) {
			return verify.SiteResolution{FQDN: fqdn, NodePubKey: appPub}, nil
		},
	}
	a.PeerIPByNodeKey = func(_ context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
		call := peerCalls.Add(1)
		// On post-dial check (call 3 of a CONNECT: 1=pre-hijack policy, 2=pre-dial, 3=post-dial),
		// simulate a compromised control server swapping the peer IP mid-dial!
		if swapIPOnPostDial.Load() && call >= 3 {
			return netip.MustParseAddr("100.64.0.99"), nil
		}
		return netip.MustParseAddr("100.64.0.20"), nil
	}
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		meshDials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, upLn.Addr().String())
	}

	proxySrv := httptest.NewServer(a)
	defer proxySrv.Close()

	sendConnectHello := func(connectHost string, hello []byte) {
		rawConn, derr := net.Dial("tcp", proxySrv.Listener.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(rawConn, "CONNECT "+connectHost+":443 HTTP/1.1\r\nHost: "+connectHost+":443\r\n\r\n")
		br := bufio.NewReader(rawConn)
		resp, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if rerr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT response: resp=%v err=%v", resp, rerr)
		}
		_, _ = rawConn.Write(hello)
		var scratch [32]byte
		_, _ = br.Read(scratch[:])
	}

	// Mismatched SNI -> ZERO DialMesh calls (proving SNI peek runs BEFORE DialMesh, H2).
	wrongHello := captureRealClientHello(t, "evil."+zone, tls.VersionTLS13, tls.VersionTLS13)
	sendConnectHello("app."+zone, wrongHello)
	if meshDials.Load() != 0 {
		t.Fatalf("mismatched SNI triggered %d DialMesh calls, want 0 (SNI peek must precede DialMesh, H2)", meshDials.Load())
	}

	// Valid SNI + post-DialMesh IP swap -> dial occurs, post-dial check fails, ZERO ClientHello bytes written (H2).
	peerCalls.Store(0)
	swapIPOnPostDial.Store(true)
	goodHello := captureRealClientHello(t, "app."+zone, tls.VersionTLS13, tls.VersionTLS13)
	sendConnectHello("app."+zone, goodHello)
	time.Sleep(40 * time.Millisecond)
	if meshDials.Load() != 1 {
		t.Fatalf("expected 1 DialMesh call on valid SNI, got %d", meshDials.Load())
	}
	if upstreamRx.Load() != 0 {
		t.Fatalf("post-DialMesh IP swap leaked %d ClientHello bytes to upstream, want 0 (H2)", upstreamRx.Load())
	}
}

func TestBootstrapCoreDialWhileGatePendingAndRebindRaceSF1N1(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.com"
	corePub := mustAgentNodePub32(t, key.NewNode().Public())
	otherPub := mustAgentNodePub32(t, key.NewNode().Public())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	cfg := &state.AgentConfig{Zone: zone, DNSServer: "100.64.0.1"}
	a := New(cfg, nil)
	a.PenLock = &stubSiteResolver{locked: true, corePub: corePub}
	a.SetPenLockGatePending(true)
	a.PeerIPByNodeKey = func(_ context.Context, pub [penlock.PubKeySize]byte) (netip.Addr, error) {
		if pub == corePub {
			return netip.MustParseAddr("100.64.0.1"), nil
		}
		return netip.Addr{}, errors.New("unknown peer")
	}
	a.VerifyPeerNodeKeyForIP = func(_ context.Context, ip netip.Addr, expected [penlock.PubKeySize]byte) error {
		if ip == netip.MustParseAddr("100.64.0.1") && expected == corePub {
			return nil
		}
		return errors.New("wrong peer key")
	}
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}

	ctx := context.Background()
	// 1. User proxy Dial MUST remain blocked while penLockGatePending=true!
	if _, derr := a.Dial(ctx, "home."+zone+":443"); !errors.Is(derr, errLockedNotReady) {
		t.Fatalf("Dial while gate pending = %v, want errLockedNotReady", derr)
	}
	// 2. Bootstrap dialer MUST refuse non-home.<zone> and non-443 ports!
	if _, derr := a.dialVerifiedCoreForBootstrap(ctx, "site."+zone+":443"); !errors.Is(derr, errLockedPolicyDenied) {
		t.Fatalf("bootstrap dial to site = %v, want errLockedPolicyDenied", derr)
	}
	if _, derr := a.dialVerifiedCoreForBootstrap(ctx, "home."+zone+":80"); !errors.Is(derr, errLockedPolicyDenied) {
		t.Fatalf("bootstrap dial to :80 = %v, want errLockedPolicyDenied", derr)
	}
	// 3. Bootstrap dialer MUST succeed to pinned home.<zone>:443 while gate is pending (SF-1)!
	conn, derr := a.dialVerifiedCoreForBootstrap(ctx, "home."+zone+":443")
	if derr != nil {
		t.Fatalf("dialVerifiedCoreForBootstrap(home:443) failed: %v (SF-1)", derr)
	}
	_ = conn.Close()

	// 4. Bootstrap dialer MUST reject post-dial WhoIs key mismatch!
	a.VerifyPeerNodeKeyForIP = func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
		return errors.New("swapped peer key")
	}
	if _, derr := a.dialVerifiedCoreForBootstrap(ctx, "home."+zone+":443"); derr == nil {
		t.Fatal("expected bootstrap dial failure on post-dial WhoIs mismatch")
	}
	_ = otherPub

	// 5. Concurrent rebindNode + Dial under -race must not race (N-1).
	var wg sync.WaitGroup
	a.SetPenLockGatePending(false)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = a.Dial(ctx, "home."+zone+":443")
			}
		}()
	}
	for range 20 {
		a.rebindNode(nil)
	}
	wg.Wait()
}

func TestResolveLockedTargetOnDemandSyncAdmitsNewSiteAndSkipsRevoked(t *testing.T) {
	t.Parallel()
	const zone = "bobo.hogman"
	corePub := mustAgentNodePub32(t, key.NewNode().Public())
	appPub := mustAgentNodePub32(t, key.NewNode().Public())

	var (
		mu        sync.Mutex
		siteReady bool
		syncCalls atomic.Int32
	)
	now := time.Unix(1_760_000_000, 0)
	cfg := &state.AgentConfig{Zone: zone, DNSServer: "100.64.0.1"}
	a := New(cfg, nil)
	a.Now = func() time.Time { return now }
	a.DialMesh = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }
	a.PeerIPByNodeKey = func(_ context.Context, pub [penlock.PubKeySize]byte) (netip.Addr, error) {
		if pub == appPub {
			return netip.MustParseAddr("100.64.0.22"), nil
		}
		return netip.Addr{}, errors.New("unknown")
	}
	a.PenLock = &stubSiteResolver{
		locked:  true,
		corePub: corePub,
		fn: func(fqdn string, _ int64) (verify.SiteResolution, error) {
			if fqdn == "revoked."+zone {
				return verify.SiteResolution{}, verify.ErrRevoked
			}
			mu.Lock()
			ready := siteReady
			mu.Unlock()
			if fqdn == "fresh."+zone && ready {
				return verify.SiteResolution{FQDN: fqdn, NodePubKey: appPub}, nil
			}
			return verify.SiteResolution{}, verify.ErrSiteNotFound
		},
	}
	a.SyncPenLock = func(context.Context) error {
		syncCalls.Add(1)
		mu.Lock()
		siteReady = true
		mu.Unlock()
		return nil
	}

	// 1. Revoked site MUST NOT trigger on-demand sync.
	if _, _, err := a.resolveLockedTarget(context.Background(), "revoked."+zone); !errors.Is(err, verify.ErrRevoked) {
		t.Fatalf("revoked site err=%v, want ErrRevoked", err)
	}
	if syncCalls.Load() != 0 {
		t.Fatalf("revoked site triggered %d syncs, want 0", syncCalls.Load())
	}

	// 2. Newly shared site (ErrSiteNotFound) triggers 1 on-demand sync and resolves immediately.
	pub, ip, err := a.resolveLockedTarget(context.Background(), "fresh."+zone)
	if err != nil || pub != appPub || ip != netip.MustParseAddr("100.64.0.22") {
		t.Fatalf("fresh site after on-demand sync = (%x, %v, %v), want (%x, 100.64.0.22, nil)", pub, ip, err, appPub)
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("syncCalls = %d, want 1", syncCalls.Load())
	}

	// 3. Another missing site within cooldown MUST NOT trigger another sync.
	if _, _, err := a.resolveLockedTarget(context.Background(), "missing."+zone); !errors.Is(err, verify.ErrSiteNotFound) {
		t.Fatalf("missing site err=%v, want ErrSiteNotFound", err)
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("cooldown violated: syncCalls = %d, want 1", syncCalls.Load())
	}

	// 4. controlSyncHTTPClient MUST strictly refuse any host other than home.<zone>:443.
	ctrlHC, err := a.controlSyncHTTPClient()
	if err != nil {
		t.Fatalf("controlSyncHTTPClient: %v", err)
	}
	tr, ok := ctrlHC.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("controlSyncHTTPClient missing Transport.DialContext")
	}
	if _, derr := tr.DialContext(context.Background(), "tcp", "other."+zone+":443"); !errors.Is(derr, errLockedPolicyDenied) {
		t.Fatalf("controlSyncHTTPClient dial non-home err=%v, want errLockedPolicyDenied", derr)
	}
	if _, derr := tr.DialContext(context.Background(), "tcp", "home."+zone+":80"); !errors.Is(derr, errLockedPolicyDenied) {
		t.Fatalf("controlSyncHTTPClient dial port 80 err=%v, want errLockedPolicyDenied", derr)
	}
}

func TestAgentPerCallHTTPClientsDisableKeepAlives(t *testing.T) {
	t.Parallel()
	a := &Agent{Cfg: &state.AgentConfig{Zone: "bobo.pens.example.test", ProxyAddr: "127.0.0.1:19001"}}
	check := func(name string, hc *http.Client, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tr, ok := hc.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s transport = %T, want *http.Transport", name, hc.Transport)
		}
		if !tr.DisableKeepAlives {
			t.Fatalf("%s must set DisableKeepAlives=true to avoid leaking idle sockets against hogman-control's per-device HTTPS cap (I-119)", name)
		}
	}
	hc1, err1 := a.meshHTTPClient()
	check("meshHTTPClient", hc1, err1)
	hc2, err2 := a.controlSyncHTTPClient()
	check("controlSyncHTTPClient", hc2, err2)
	hc3, err3 := a.bootstrapCoreHTTPClient()
	check("bootstrapCoreHTTPClient", hc3, err3)
	hc4, err4 := penapi.PenClient(a.Cfg)
	check("penapi.PenClient", hc4, err4)
}
