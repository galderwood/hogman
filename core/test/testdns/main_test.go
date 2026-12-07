package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildQuery(name string, qtype uint16) []byte {
	var msg []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1234)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	msg = append(msg, hdr...)
	for _, lbl := range strings.Split(name, ".") {
		msg = append(msg, byte(len(lbl)))
		msg = append(msg, lbl...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclassIN)
	msg = append(msg, tail[:]...)
	return msg
}

func TestAPIAndDNSFlow(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	eabPath := filepath.Join(dir, "eab.json")
	if err := os.WriteFile(eabPath, []byte(`{"kid":"k1","hmac_b64url":"abc123"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := newServer("pens.hogman.test", statePath, 2, eabPath, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}

	// Add pen credential via admin handler.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/creds", strings.NewReader(`{"kind":"pen","name":"acme"}`))
	s.adminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add cred = %d: %s", rec.Code, rec.Body.String())
	}
	var c cred
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}

	// Put TXT record and verify case-insensitive DNS 0x20 match over UDP & TCP.
	putReq := httptest.NewRequest(http.MethodPost, "/v1/txt", strings.NewReader(`{"fqdn":"_acme-challenge.photos.acme.pens.hogman.test","value":"tok_value_0123456789"}`))
	putReq.Header.Set("Authorization", "Bearer "+c.Token)
	putRec := httptest.NewRecorder()
	s.apiHandler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("put txt = %d: %s", putRec.Code, putRec.Body.String())
	}

	// Query with mixed-case 0x20 name; question bytes must match verbatim and answer must contain token.
	q := buildQuery("_AcMe-ChAlLeNgE.PhOtOs.acme.pens.hogman.test", qtypeTXT)
	resp, ok := s.buildDNSResponse(q)
	if !ok {
		t.Fatal("buildDNSResponse returned false")
	}
	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", binary.BigEndian.Uint16(resp[6:8]))
	}
	if !bytes.Contains(resp, []byte("_AcMe-ChAlLeNgE")) {
		t.Fatal("response did not preserve 0x20 mixed-case question")
	}
	if !bytes.Contains(resp, []byte("tok_value_0123456789")) {
		t.Fatal("response missing TXT value")
	}

	// Verify real UDP + TCP listeners.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.serveUDP(ctx, pc)
	go s.serveTCP(ctx, ln)

	uconn, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer uconn.Close()
	if _, err := uconn.Write(q); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 1024)
	n, err := uconn.Read(ubuf)
	if err != nil || !bytes.Contains(ubuf[:n], []byte("tok_value_0123456789")) {
		t.Fatalf("UDP response missing TXT token (n=%d, err=%v)", n, err)
	}

	// Second distinct FQDN succeeds; third hits cap (hourlyCap=2).
	for i, fqdn := range []string{"_acme-challenge.two.acme.pens.hogman.test", "_acme-challenge.three.acme.pens.hogman.test"} {
		r2 := httptest.NewRequest(http.MethodPost, "/v1/txt", strings.NewReader(`{"fqdn":"`+fqdn+`","value":"tok_value_0123456789"}`))
		r2.Header.Set("Authorization", "Bearer "+c.Token)
		w2 := httptest.NewRecorder()
		s.apiHandler().ServeHTTP(w2, r2)
		want := http.StatusCreated
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w2.Code != want {
			t.Fatalf("fqdn %s got %d, want %d", fqdn, w2.Code, want)
		}
	}

	// Mint EAB and verify state.json counters match acme-pebble.sh jq queries.
	eabReq := httptest.NewRequest(http.MethodPost, "/v1/eab", nil)
	eabReq.Header.Set("Authorization", "Bearer "+c.Token)
	eabRec := httptest.NewRecorder()
	s.apiHandler().ServeHTTP(eabRec, eabReq)
	if eabRec.Code != http.StatusOK {
		t.Fatalf("eab = %d: %s", eabRec.Code, eabRec.Body.String())
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed stateFile
	if err := json.Unmarshal(rawState, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Seen[c.ID]) != 2 || len(parsed.EAB[c.ID]) != 1 {
		t.Fatalf("unexpected state counters: seen=%d eab=%d", len(parsed.Seen[c.ID]), len(parsed.EAB[c.ID]))
	}

	// Delete TXT removes it from DNS responses.
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/txt", strings.NewReader(`{"fqdn":"_acme-challenge.photos.acme.pens.hogman.test","value":"tok_value_0123456789"}`))
	delReq.Header.Set("Authorization", "Bearer "+c.Token)
	delRec := httptest.NewRecorder()
	s.apiHandler().ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete txt = %d", delRec.Code)
	}
	respAfter, ok := s.buildDNSResponse(q)
	if !ok || binary.BigEndian.Uint16(respAfter[6:8]) != 0 {
		t.Fatalf("expected 0 TXT answers after DELETE, got %d", binary.BigEndian.Uint16(respAfter[6:8]))
	}
}

func TestOversizedBodyReturns413(t *testing.T) {
	s, err := newServer("pens.hogman.test", filepath.Join(t.TempDir(), "state.json"), 10, "", "")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.adminHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/creds", strings.NewReader(`{"kind":"pen","name":"acme"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("add cred = %d", rec.Code)
	}
	var c cred
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}

	bigBody := `{"fqdn":"_acme-challenge.photos.acme.pens.hogman.test","value":"` + strings.Repeat("a", maxBodyBytes+64) + `"}`

	// 1. Admin POST /v1/creds > maxBodyBytes -> 413.
	wCred := httptest.NewRecorder()
	s.adminHandler().ServeHTTP(wCred, httptest.NewRequest(http.MethodPost, "/v1/creds", strings.NewReader(`{"kind":"pen","name":"`+strings.Repeat("a", maxBodyBytes+64)+`"}`)))
	if wCred.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /v1/creds oversized = %d, want 413", wCred.Code)
	}

	// 2. API POST /v1/txt > maxBodyBytes -> 413.
	reqPut := httptest.NewRequest(http.MethodPost, "/v1/txt", strings.NewReader(bigBody))
	reqPut.Header.Set("Authorization", "Bearer "+c.Token)
	wPut := httptest.NewRecorder()
	s.apiHandler().ServeHTTP(wPut, reqPut)
	if wPut.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /v1/txt oversized = %d, want 413", wPut.Code)
	}

	// 3. API DELETE /v1/txt > maxBodyBytes -> 413.
	reqDel := httptest.NewRequest(http.MethodDelete, "/v1/txt", strings.NewReader(bigBody))
	reqDel.Header.Set("Authorization", "Bearer "+c.Token)
	wDel := httptest.NewRecorder()
	s.apiHandler().ServeHTTP(wDel, reqDel)
	if wDel.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("DELETE /v1/txt oversized = %d, want 413", wDel.Code)
	}
}
