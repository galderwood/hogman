package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func TestClientIPFromTrustedProxies(t *testing.T) {
	trusted := DefaultTrustedProxyCIDRs()

	t.Run("single trusted edge hop", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", nil)
		req.RemoteAddr = "10.200.0.1:44321"
		req.Header.Set("X-Forwarded-For", "203.0.113.5")
		if got := clientIPFromTrustedProxies(req, trusted); got != "203.0.113.5" {
			t.Fatalf("got %q, want 203.0.113.5", got)
		}
	})

	t.Run("two trusted proxy hops walks right-to-left", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", nil)
		req.RemoteAddr = "10.200.0.1:44321"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.5")
		if got := clientIPFromTrustedProxies(req, trusted); got != "203.0.113.5" {
			t.Fatalf("got %q, want 203.0.113.5", got)
		}
	})

	t.Run("spoofed leftmost IP ignored across two trusted hops", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", nil)
		req.RemoteAddr = "10.200.0.1:44321"
		req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.5, 10.0.0.5")
		if got := clientIPFromTrustedProxies(req, trusted); got != "203.0.113.5" {
			t.Fatalf("got %q, want 203.0.113.5", got)
		}
	})

	t.Run("multiple XFF header lines walks right-to-left across all headers", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", nil)
		req.RemoteAddr = "10.200.0.1:44321"
		req.Header.Add("X-Forwarded-For", "1.2.3.4")
		req.Header.Add("X-Forwarded-For", "203.0.113.9, 172.18.0.2")
		if got := clientIPFromTrustedProxies(req, trusted); got != "203.0.113.9" {
			t.Fatalf("got %q, want 203.0.113.9", got)
		}
	})

	t.Run("untrusted direct peer spoofing XFF is ignored", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", nil)
		req.RemoteAddr = "198.51.100.9:51234"
		req.Header.Set("X-Forwarded-For", "1.2.3.4")
		if got := clientIPFromTrustedProxies(req, trusted); got != "198.51.100.9" {
			t.Fatalf("got %q, want 198.51.100.9 (XFF from untrusted peer must be ignored)", got)
		}
	})

	t.Run("malformed entry inside XFF fails closed to peer IP", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", nil)
		req.RemoteAddr = "10.200.0.1:44321"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, not-an-ip")
		if got := clientIPFromTrustedProxies(req, trusted); got != "10.200.0.1" {
			t.Fatalf("got %q, want 10.200.0.1", got)
		}
	})

	t.Run("ParseTrustedProxyCIDRs parses IPs and CIDRs", func(t *testing.T) {
		pfxs, err := ParseTrustedProxyCIDRs("10.200.0.1, 172.18.0.0/16, ::1")
		if err != nil {
			t.Fatalf("ParseTrustedProxyCIDRs: %v", err)
		}
		if len(pfxs) != 3 {
			t.Fatalf("got %d prefixes, want 3", len(pfxs))
		}
		if _, err := ParseTrustedProxyCIDRs("not-a-cidr"); err == nil {
			t.Fatal("expected error for invalid CIDR")
		}
	})
}

func TestWriteErrorIncludesCodeWhenPresent(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	rec := httptest.NewRecorder()
	writeError(logger, rec, &registrar.Error{
		Kind: registrar.KindConflict,
		Code: "handle_taken",
		Msg:  `handle "alice" is taken`,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["code"] != "handle_taken" || body["error"] == "" {
		t.Fatalf("body = %+v, want code=handle_taken and non-empty error", body)
	}

	rec2 := httptest.NewRecorder()
	writeError(logger, rec2, &registrar.Error{
		Kind: registrar.KindConflict,
		Msg:  "generic conflict",
	})
	var body2 map[string]string
	if err := json.Unmarshal(rec2.Body.Bytes(), &body2); err != nil {
		t.Fatal(err)
	}
	if _, hasCode := body2["code"]; hasCode {
		t.Fatalf("unexpected code field when empty: %+v", body2)
	}
}
