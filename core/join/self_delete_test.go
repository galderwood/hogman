package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func withFastSelfDeleteTimeouts(t *testing.T) {
	t.Helper()
	oldDel, oldConf, oldPoll := penapi.SelfDeleteTimeout, penapi.ConfirmDeleteTimeout, penapi.ConfirmPollInterval
	penapi.SelfDeleteTimeout = 150 * time.Millisecond
	penapi.ConfirmDeleteTimeout = 150 * time.Millisecond
	penapi.ConfirmPollInterval = 15 * time.Millisecond
	t.Cleanup(func() {
		penapi.SelfDeleteTimeout = oldDel
		penapi.ConfirmDeleteTimeout = oldConf
		penapi.ConfirmPollInterval = oldPoll
	})
}

func newMockHomeClient(srv *httptest.Server) *http.Client {
	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		panic(err)
	}
	hc := srv.Client()
	hc.Timeout = 30 * time.Second
	baseRT := hc.Transport
	hc.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		r2 := req.Clone(req.Context())
		r2.URL.Scheme = srvURL.Scheme
		r2.URL.Host = srvURL.Host
		return baseRT.RoundTrip(r2)
	})
	return hc
}

func TestRemoveOwnDeviceWithStates(t *testing.T) {
	withFastSelfDeleteTimeouts(t)
	const zone = "bobo.pens.example.test"

	t.Run("202 Accepted returns true immediately", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/me" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"this_device":{"id":9}}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()
		if !removeOwnDeviceWith(context.Background(), newMockHomeClient(srv), zone, nil, ui.Default()) {
			t.Fatal("expected true on 202")
		}
	})

	t.Run("code 0 confirmed by NeedsLogin returns true", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		var delSeen atomic.Bool
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/me" && !delSeen.Load() {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"this_device":{"id":9}}`))
				return
			}
			delSeen.Store(true)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()
		if !removeOwnDeviceWith(context.Background(), newMockHomeClient(srv), zone, func(context.Context) bool { return true }, ui.Default()) {
			t.Fatal("expected true when control plane confirms NeedsLogin")
		}
	})

	t.Run("code 0 with active /me 200 returns false", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/me" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"this_device":{"id":9}}`))
				return
			}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()
		if removeOwnDeviceWith(context.Background(), newMockHomeClient(srv), zone, func(context.Context) bool { return true }, ui.Default()) {
			t.Fatal("expected false when /api/me still returns 200")
		}
	})
}
