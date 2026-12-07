package headscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientNodeValidationAndErrors(t *testing.T) {
	longErrBody := strings.Repeat("é", 4096) + "-END"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/node/42":
			_, _ = w.Write([]byte(`{"node":{"id":"42","name":"laptop","tags":["tag:server"]}}`))
		case "/api/v1/node/mismatch":
			_, _ = w.Write([]byte(`{"node":{"id":"99"}}`))
		case "/api/v1/node/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`node not found`))
		case "/api/v1/user":
			_, _ = w.Write([]byte(`{"users":[{"id":"1","name":"bob"}]}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(longErrBody))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "secret")
	ctx := context.Background()

	n, err := c.Node(ctx, "42")
	if err != nil || n.ID != "42" || !n.HasTag("tag:server") {
		t.Fatalf("Node(42) = %+v, %v", n, err)
	}
	if _, err := c.Node(ctx, "../etc"); err == nil {
		t.Fatal("expected invalid node id error")
	}
	if _, err := c.Node(ctx, "mismatch"); err == nil {
		t.Fatal("expected mismatched node id error")
	}
	if _, err := c.Node(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Node(missing) err = %v, want ErrNotFound", err)
	}
	if err := c.DeleteNode(ctx, "missing"); err != nil {
		t.Fatalf("DeleteNode(missing) should be idempotent, got %v", err)
	}
	if _, err := c.UserByName(ctx, "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UserByName(alice) err = %v, want ErrNotFound", err)
	}
	if err := c.Health(ctx); err == nil {
		t.Fatal("expected 500 error on /health")
	} else {
		var he *Error
		if !errors.As(err, &he) || he.Status != 500 || he.Body != longErrBody {
			t.Fatalf("expected full error body without truncation, got status=%d len=%d", he.Status, len(he.Body))
		}
	}
}

func TestHeadscaleClientHardening(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/node", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponseBytes+16))
	})
	mux.HandleFunc("GET /api/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(bytes.Repeat([]byte("E"), maxErrorBytes+500))
	})
	mux.HandleFunc("GET /api/v1/node/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case "42":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": Node{ID: "99"}})
		case "404":
			http.Error(w, "node not found", http.StatusNotFound)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"node": Node{ID: r.PathValue("id")}})
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	hs := New(srv.URL, "k")

	if _, err := hs.Nodes(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("oversized Nodes() err = %v, want overflow error", err)
	}
	_, err := hs.Policy(context.Background())
	var he *Error
	if !errors.As(err, &he) || he.Status != 500 || !strings.Contains(he.Body, "not read") || strings.Contains(he.Body, "EEEE") {
		t.Fatalf("oversized error body should refuse without partial content: err=%v", err)
	}
	for _, badID := range []string{"  ", ".", "..", "1/2", "1\\2"} {
		if _, err := hs.Node(context.Background(), badID); err == nil {
			t.Fatalf("Node(%q) succeeded, want error", badID)
		}
	}
	if _, err := hs.Node(context.Background(), "42"); err == nil || !strings.Contains(err.Error(), "mismatched") {
		t.Fatalf("Node(42) with id=99 response: err=%v, want mismatched error", err)
	}
	if _, err := hs.Node(context.Background(), "404"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Node(404) err=%v, want ErrNotFound", err)
	}
	if n, err := hs.Node(context.Background(), "7"); err != nil || n.ID != "7" {
		t.Fatalf("Node(7) = (%+v, %v)", n, err)
	}
}

func TestIsAlreadyExpiredPinnedToHeadscale0297(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "headscale 0.29.7 plain ErrPreAuthKeyExpired",
			err:  &Error{Status: http.StatusInternalServerError, Body: "auth-key expired"},
			want: true,
		},
		{
			name: "headscale 0.29.7 grpc-gateway JSON ErrPreAuthKeyExpired",
			err:  &Error{Status: http.StatusInternalServerError, Body: `{"code":2,"message":"auth-key expired","details":[]}`},
			want: true,
		},
		{
			name: "headscale 0.29.7 ErrSingleUseAuthKeyHasBeenUsed",
			err:  &Error{Status: http.StatusInternalServerError, Body: `{"code":2,"message":"auth-key has already been used","details":[]}`},
			want: false,
		},
		{
			name: "expired API key 401 must fail closed",
			err:  &Error{Status: http.StatusUnauthorized, Body: "api key expired"},
			want: false,
		},
		{
			name: "expired API key 500 must fail closed",
			err:  &Error{Status: http.StatusInternalServerError, Body: "api key expired"},
			want: false,
		},
		{
			name: "auth-key expired on 401 must fail closed",
			err:  &Error{Status: http.StatusUnauthorized, Body: "auth-key expired"},
			want: false,
		},
		{
			name: "unrelated TLS cert expired must fail closed",
			err:  &Error{Status: http.StatusBadGateway, Body: "x509: certificate has expired"},
			want: false,
		},
		{
			name: "non headscale.Error",
			err:  errors.New("auth-key expired"),
			want: false,
		},
	}
	for _, tc := range cases {
		if got := IsAlreadyExpired(tc.err); got != tc.want {
			t.Errorf("%s: IsAlreadyExpired(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestIsAlreadyUsedPinnedToHeadscale0297(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "headscale 0.29.7 plain ErrSingleUseAuthKeyHasBeenUsed",
			err:  &Error{Status: http.StatusInternalServerError, Body: "auth-key has already been used"},
			want: true,
		},
		{
			name: "headscale 0.29.7 grpc-gateway JSON ErrSingleUseAuthKeyHasBeenUsed",
			err:  &Error{Status: http.StatusInternalServerError, Body: `{"code":2,"message":"auth-key has already been used","details":[]}`},
			want: true,
		},
		{
			name: "auth-key expired is not already used",
			err:  &Error{Status: http.StatusInternalServerError, Body: "auth-key expired"},
			want: false,
		},
		{
			name: "401 must fail closed",
			err:  &Error{Status: http.StatusUnauthorized, Body: "auth-key has already been used"},
			want: false,
		},
		{
			name: "non headscale.Error",
			err:  errors.New("auth-key has already been used"),
			want: false,
		},
	}
	for _, tc := range cases {
		if got := IsAlreadyUsed(tc.err); got != tc.want {
			t.Errorf("%s: IsAlreadyUsed(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestEnsureUserDoesNotCreateOnTransientError(t *testing.T) {
	var postCount int
	var failGet bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			if failGet {
				http.Error(w, "upstream unavailable", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []User{}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user":
			postCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"user": User{ID: "7", Name: "alice"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "secret")
	failGet = true
	if _, err := c.EnsureUser(context.Background(), "alice"); err == nil {
		t.Fatal("expected EnsureUser to fail when GET /api/v1/user returns 500")
	}
	if postCount != 0 {
		t.Fatalf("EnsureUser issued %d POST /api/v1/user calls on transient error, want 0", postCount)
	}

	failGet = false
	u, err := c.EnsureUser(context.Background(), "alice")
	if err != nil || u.ID != "7" || postCount != 1 {
		t.Fatalf("EnsureUser after ErrNotFound = (%+v, %v), postCount=%d", u, err, postCount)
	}

	// HTTP 404 from GET /api/v1/user is also treated as ErrNotFound.
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			http.Error(w, "not found", http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": User{ID: "8", Name: "bob"}})
		}
	}))
	defer srv404.Close()
	c404 := New(srv404.URL, "secret")
	if u2, err := c404.EnsureUser(context.Background(), "bob"); err != nil || u2.ID != "8" {
		t.Fatalf("EnsureUser on 404 GET = (%+v, %v), want user 8", u2, err)
	}
}
