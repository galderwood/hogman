// Command testdns is a minimal, test-only DNS-01 and EAB stub used exclusively
// by Hogman's offline Pebble E2E suites (core/test/acme-pebble.sh and
// core/test/phases/01-deploy-and-invites.sh).
//
// Production authoritative DNS-01 hosting is operated by hogman.network.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	qtypeNS      = 2
	qtypeSOA     = 6
	qtypeTXT     = 16
	qclassIN     = 1
	maxBodyBytes = 4096
)

type cred struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Token string `json:"token"`
}

type stateFile struct {
	Creds map[string]cred                 `json:"creds"`
	Seen  map[string]map[string]time.Time `json:"seen"`
	EAB   map[string][]time.Time          `json:"eab"`
}

type server struct {
	zone       string
	statePath  string
	hourlyCap  int
	eabFile    string
	gtsContact string

	mu    sync.Mutex
	st    stateFile
	byTok map[string]cred
	txts  map[string][]string
}

func newServer(zone, statePath string, hourlyCap int, eabFile, gtsContact string) (*server, error) {
	s := &server{
		zone:       normalizeFQDN(zone),
		statePath:  statePath,
		hourlyCap:  hourlyCap,
		eabFile:    strings.TrimSpace(eabFile),
		gtsContact: strings.TrimSpace(gtsContact),
		st: stateFile{
			Creds: map[string]cred{},
			Seen:  map[string]map[string]time.Time{},
			EAB:   map[string][]time.Time{},
		},
		byTok: map[string]cred{},
		txts:  map[string][]string{},
	}
	if statePath != "" {
		if raw, err := os.ReadFile(statePath); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &s.st); err != nil {
				return nil, fmt.Errorf("parse state %s: %w", statePath, err)
			}
			if s.st.Creds == nil {
				s.st.Creds = map[string]cred{}
			}
			if s.st.Seen == nil {
				s.st.Seen = map[string]map[string]time.Time{}
			}
			if s.st.EAB == nil {
				s.st.EAB = map[string][]time.Time{}
			}
			for _, c := range s.st.Creds {
				s.byTok[c.Token] = c
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return s, nil
}

func (s *server) saveLocked() error {
	if s.statePath == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.statePath), 0o750); err != nil {
		return err
	}
	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath)
}

func normalizeFQDN(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *server) authCred(r *http.Request) (cred, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	tok, ok := strings.CutPrefix(hdr, "Bearer ")
	if !ok || tok == "" {
		return cred{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for storedTok, c := range s.byTok {
		if subtle.ConstantTimeCompare([]byte(storedTok), []byte(tok)) == 1 {
			return c, true
		}
	}
	return cred{}, false
}

func (s *server) inScope(c cred, fqdn string) bool {
	fqdn = normalizeFQDN(fqdn)
	if !strings.HasPrefix(fqdn, "_acme-challenge.") {
		return false
	}
	if c.Kind == "pen" {
		suffix := "." + c.Name + "." + s.zone
		return strings.HasSuffix(fqdn, suffix)
	}
	return false
}

func (s *server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/txt", s.handlePutTXT)
	mux.HandleFunc("DELETE /v1/txt", s.handleDeleteTXT)
	mux.HandleFunc("POST /v1/eab", s.handleEAB)
	return mux
}

func (s *server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/creds", s.handleListCreds)
	mux.HandleFunc("POST /v1/creds", s.handleAddCred)
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unexpected trailing json"})
		return false
	}
	return true
}

func (s *server) handleListCreds(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := make([]cred, 0, len(s.st.Creds))
	for _, c := range s.st.Creds {
		out = append(out, cred{ID: c.ID, Kind: c.Kind, Name: c.Name})
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *server) handleAddCred(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Kind = strings.TrimSpace(req.Kind)
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	if req.Kind != "pen" || req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected kind=pen and non-empty name"})
		return
	}
	c := cred{
		ID:    "cred_" + randomHex(8),
		Kind:  req.Kind,
		Name:  req.Name,
		Token: randomHex(24),
	}
	s.mu.Lock()
	s.st.Creds[c.ID] = c
	s.byTok[c.Token] = c
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (s *server) handlePutTXT(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authCred(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		FQDN  string `json:"fqdn"`
		Value string `json:"value"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	fqdn := normalizeFQDN(req.FQDN)
	val := strings.TrimSpace(req.Value)
	if !s.inScope(c, fqdn) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "fqdn out of scope"})
		return
	}
	if val == "" || len(val) > 255 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid txt value"})
		return
	}

	s.mu.Lock()
	if s.st.Seen[c.ID] == nil {
		s.st.Seen[c.ID] = map[string]time.Time{}
	}
	if _, already := s.st.Seen[c.ID][fqdn]; !already && s.hourlyCap > 0 && len(s.st.Seen[c.ID]) >= s.hourlyCap {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "hourly distinct fqdn cap reached"})
		return
	}
	s.st.Seen[c.ID][fqdn] = time.Now().UTC()
	cur := s.txts[fqdn]
	found := false
	for _, existing := range cur {
		if existing == val {
			found = true
			break
		}
	}
	if !found {
		s.txts[fqdn] = append(cur, val)
	}
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	slog.Info("txt put", "fqdn", fqdn)
	w.WriteHeader(http.StatusCreated)
}

func (s *server) handleDeleteTXT(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authCred(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		FQDN  string `json:"fqdn"`
		Value string `json:"value"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	fqdn := normalizeFQDN(req.FQDN)
	if !s.inScope(c, fqdn) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "fqdn out of scope"})
		return
	}
	s.mu.Lock()
	cur := s.txts[fqdn]
	if req.Value == "" {
		delete(s.txts, fqdn)
	} else {
		kept := cur[:0]
		for _, existing := range cur {
			if existing != req.Value {
				kept = append(kept, existing)
			}
		}
		if len(kept) == 0 {
			delete(s.txts, fqdn)
		} else {
			s.txts[fqdn] = kept
		}
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleEAB(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authCred(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.eabFile == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "fallback EAB not configured"})
		return
	}
	raw, err := os.ReadFile(s.eabFile)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	var pair struct {
		KID        string `json:"kid"`
		HMACB64URL string `json:"hmac_b64url"`
		Contact    string `json:"contact,omitempty"`
	}
	if err := json.Unmarshal(raw, &pair); err != nil || pair.KID == "" || pair.HMACB64URL == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid test EAB file"})
		return
	}
	if pair.Contact == "" && s.gtsContact != "" {
		pair.Contact = s.gtsContact
	}
	s.mu.Lock()
	s.st.EAB[c.ID] = append(s.st.EAB[c.ID], time.Now().UTC())
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

// buildDNSResponse answers RFC 1035 TXT, SOA, and NS queries authoritatively
// and returns NOERROR/NODATA for all other types (such as CAA, A, AAAA).
// The original Question wire bytes are echoed verbatim to preserve DNS 0x20
// mixed-case randomization used by Pebble -strict.
func (s *server) buildDNSResponse(req []byte) ([]byte, bool) {
	if len(req) < 12 {
		return nil, false
	}
	qdcount := binary.BigEndian.Uint16(req[4:6])
	if qdcount < 1 {
		return nil, false
	}

	qname, qnameEnd, ok := parseDNSName(req, 12)
	if !ok || qnameEnd+4 > len(req) {
		return nil, false
	}
	qtype := binary.BigEndian.Uint16(req[qnameEnd : qnameEnd+2])
	qclass := binary.BigEndian.Uint16(req[qnameEnd+2 : qnameEnd+4])
	qRaw := req[12 : qnameEnd+4]

	reqFlags := binary.BigEndian.Uint16(req[2:4])
	respFlags := uint16(0x8400) | (reqFlags & 0x7900) // QR=1, AA=1, preserve Opcode & RD

	var answers []byte
	var ancount uint16
	var authority []byte
	var nscount uint16

	norm := normalizeFQDN(qname)
	if qclass == qclassIN {
		switch qtype {
		case qtypeTXT:
			s.mu.Lock()
			vals := append([]string(nil), s.txts[norm]...)
			s.mu.Unlock()
			for _, v := range vals {
				answers = append(answers, buildTXTRR(v)...)
				ancount++
			}
		case qtypeSOA:
			answers = append(answers, buildSOARR(s.zone, true)...)
			ancount = 1
		case qtypeNS:
			answers = append(answers, buildNSRR(s.zone)...)
			ancount = 1
		}
	}
	if ancount == 0 {
		authority = buildSOARR(s.zone, false)
		nscount = 1
	}

	resp := make([]byte, 12, 12+len(qRaw)+len(answers)+len(authority))
	copy(resp[0:2], req[0:2]) // ID
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], ancount)
	binary.BigEndian.PutUint16(resp[8:10], nscount)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	resp = append(resp, qRaw...)
	resp = append(resp, answers...)
	resp = append(resp, authority...)
	return resp, true
}

func parseDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		n := int(msg[off])
		off++
		if n == 0 {
			return strings.Join(labels, "."), off, true
		}
		if n&0xC0 != 0 || off+n > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+n]))
		off += n
	}
}

func encodeDNSName(name string) []byte {
	name = normalizeFQDN(name)
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, lbl := range strings.Split(name, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			continue
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	return append(out, 0)
}

func buildTXTRR(val string) []byte {
	var rdata []byte
	for len(val) > 0 {
		n := len(val)
		if n > 255 {
			n = 255
		}
		rdata = append(rdata, byte(n))
		rdata = append(rdata, val[:n]...)
		val = val[n:]
	}
	rr := make([]byte, 12, 12+len(rdata))
	rr[0], rr[1] = 0xC0, 0x0C // pointer to question QNAME at offset 12
	binary.BigEndian.PutUint16(rr[2:4], qtypeTXT)
	binary.BigEndian.PutUint16(rr[4:6], qclassIN)
	binary.BigEndian.PutUint32(rr[6:10], 1)
	binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
	return append(rr, rdata...)
}

func buildNSRR(zone string) []byte {
	rdata := encodeDNSName("ns1." + zone)
	rr := make([]byte, 12, 12+len(rdata))
	rr[0], rr[1] = 0xC0, 0x0C
	binary.BigEndian.PutUint16(rr[2:4], qtypeNS)
	binary.BigEndian.PutUint16(rr[4:6], qclassIN)
	binary.BigEndian.PutUint32(rr[6:10], 60)
	binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
	return append(rr, rdata...)
}

func buildSOARR(zone string, usePtr bool) []byte {
	var owner []byte
	if usePtr {
		owner = []byte{0xC0, 0x0C}
	} else {
		owner = encodeDNSName(zone)
	}
	var rdata []byte
	rdata = append(rdata, encodeDNSName("ns1."+zone)...)
	rdata = append(rdata, encodeDNSName("hostmaster."+zone)...)
	var timers [20]byte
	binary.BigEndian.PutUint32(timers[0:4], 1)   // serial
	binary.BigEndian.PutUint32(timers[4:8], 60)  // refresh
	binary.BigEndian.PutUint32(timers[8:12], 60) // retry
	binary.BigEndian.PutUint32(timers[12:16], 600)
	binary.BigEndian.PutUint32(timers[16:20], 60)
	rdata = append(rdata, timers[:]...)

	hdr := make([]byte, 10)
	binary.BigEndian.PutUint16(hdr[0:2], qtypeSOA)
	binary.BigEndian.PutUint16(hdr[2:4], qclassIN)
	binary.BigEndian.PutUint32(hdr[4:8], 60)
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))

	out := make([]byte, 0, len(owner)+len(hdr)+len(rdata))
	out = append(out, owner...)
	out = append(out, hdr...)
	out = append(out, rdata...)
	return out
}

func (s *server) serveUDP(ctx context.Context, pc net.PacketConn) {
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if resp, ok := s.buildDNSResponse(buf[:n]); ok {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func (s *server) serveTCP(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleTCPConn(conn)
	}
}

func (s *server) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 12 || n > 4096 {
		return
	}
	req := make([]byte, n)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	resp, ok := s.buildDNSResponse(req)
	if !ok {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(resp)
}

func listenUnix(path string, mode os.FileMode, gid int) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if gid >= 0 {
		_ = os.Chown(path, -1, gid)
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func unixHTTPClient(sock string) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func runCredCLI(args []string) error {
	sock := os.Getenv("CDNS_ADMIN_SOCK")
	if sock == "" {
		sock = "/cdns/admin.sock"
	}
	if len(args) == 0 {
		return errors.New("usage: testdns cred <list|add pen NAME>")
	}
	cli := unixHTTPClient(sock)
	switch args[0] {
	case "list":
		resp, err := cli.Get("http://unix/v1/creds")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("cred list HTTP %d", resp.StatusCode)
		}
		var creds []cred
		if err := json.NewDecoder(resp.Body).Decode(&creds); err != nil {
			return err
		}
		for _, c := range creds {
			fmt.Printf("%s %s %s\n", c.ID, c.Kind, c.Name)
		}
		return nil
	case "add":
		if len(args) < 3 {
			return errors.New("usage: testdns cred add pen <name>")
		}
		body, _ := json.Marshal(map[string]string{"kind": args[1], "name": args[2]})
		resp, err := cli.Post("http://unix/v1/creds", "application/json", bytes.NewReader(body))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
			if err != nil {
				return fmt.Errorf("cred add HTTP %d (read error: %v)", resp.StatusCode, err)
			}
			if len(raw) > maxBodyBytes {
				return fmt.Errorf("cred add HTTP %d (error body exceeded %d-byte limit; rejected without truncation)", resp.StatusCode, maxBodyBytes)
			}
			return fmt.Errorf("cred add HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var created cred
		if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
			return err
		}
		fmt.Printf("id: %s\ntoken: %s\n", created.ID, created.Token)
		return nil
	default:
		return fmt.Errorf("unknown cred subcommand %q", args[0])
	}
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: testdns <serve|cred>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "cred":
		if err := runCredCLI(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	case "serve":
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}

	listenAddr := envOr("CDNS_LISTEN", "0.0.0.0:53")
	zone := envOr("CDNS_PENS_ZONE", "pens.hogman.test")
	statePath := envOr("CDNS_STATE", "/cdns/state.json")
	apiSock := envOr("CDNS_API_SOCK", "/run/hogman-acme/api.sock")
	adminSock := envOr("CDNS_ADMIN_SOCK", "/cdns/admin.sock")
	eabFile := os.Getenv("CDNS_TEST_EAB_FILE")
	gtsContact := os.Getenv("CDNS_GTS_CONTACT")

	hourlyCap := 10
	if raw := strings.TrimSpace(os.Getenv("CDNS_HOURLY_CAP")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			fmt.Fprintf(os.Stderr, "invalid CDNS_HOURLY_CAP: %q\n", raw)
			os.Exit(2)
		}
		hourlyCap = n
	}
	apiGID := 65532
	if raw := strings.TrimSpace(os.Getenv("CDNS_API_GID")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid CDNS_API_GID: %q\n", raw)
			os.Exit(2)
		}
		apiGID = n
	}

	srv, err := newServer(zone, statePath, hourlyCap, eabFile, gtsContact)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	udpPC, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen udp %s: %v\n", listenAddr, err)
		os.Exit(1)
	}
	tcpLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen tcp %s: %v\n", listenAddr, err)
		os.Exit(1)
	}
	apiLn, err := listenUnix(apiSock, 0o660, apiGID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen api %s: %v\n", apiSock, err)
		os.Exit(1)
	}
	adminLn, err := listenUnix(adminSock, 0o600, -1)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen admin %s: %v\n", adminSock, err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go srv.serveUDP(ctx, udpPC)
	go srv.serveTCP(ctx, tcpLn)

	apiHTTP := &http.Server{Handler: srv.apiHandler(), ReadHeaderTimeout: 5 * time.Second}
	adminHTTP := &http.Server{Handler: srv.adminHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = apiHTTP.Serve(apiLn) }()
	go func() { _ = adminHTTP.Serve(adminLn) }()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = apiHTTP.Shutdown(shutCtx)
	_ = adminHTTP.Shutdown(shutCtx)
	_ = os.Remove(apiSock)
	_ = os.Remove(adminSock)
}
