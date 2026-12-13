package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestRedeemWithHandleFriendlyInvalidTokenCopy(t *testing.T) {
	t.Parallel()

	var respBody string
	var twoStepBare bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.Header().Set("Content-Type", "application/json")
		if twoStepBare && in["handle"] == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"handle_required","error":"choose a handle to join this pen"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	u := &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}

	cases := []struct {
		name      string
		link      *link.Link
		handle    string
		body      string
		twoStep   bool
		wantExact string
	}{
		{
			name:      "invite_new_server",
			link:      &link.Link{Host: host, InviteToken: "hmo_aaaabbbbcccc", CodeHint: "i", ShortCode: "aaaa-bbbb-cccc"},
			handle:    "alice",
			body:      `{"code":"invalid_token","error":"This link or code isn't valid. It may have expired, already been used, or been closed. Ask whoever sent it for a fresh one."}`,
			wantExact: "This invite isn't valid. It may have expired, already been used, or been cancelled. Ask whoever sent it for a fresh link.",
		},
		{
			name:      "invite_legacy_server",
			link:      &link.Link{Host: host, InviteToken: "hmo_aaaabbbbcccc", CodeHint: "i", ShortCode: "aaaa-bbbb-cccc"},
			handle:    "alice",
			body:      `{"error":"invite not valid"}`,
			wantExact: "This invite isn't valid. It may have expired, already been used, or been cancelled. Ask whoever sent it for a fresh link.",
		},
		{
			name:      "pen_code_c_hint",
			link:      &link.Link{Host: host, InviteToken: "hmp_aaaabbbbcccc", CodeHint: "c", ShortCode: "aaaa-bbbb-cccc", IsPenCode: true},
			handle:    "alice",
			body:      `{"code":"invalid_token","error":"This link or code isn't valid. It may have expired, already been used, or been closed. Ask whoever sent it for a fresh one."}`,
			wantExact: "This pen code isn't valid. It may have expired, reached its join limit, or been closed. Ask an admin for the current pen code.",
		},
		{
			name:      "device_setup_d_hint",
			link:      &link.Link{Host: host, InviteToken: "hmo_aaaabbbbcccc", CodeHint: "d", ShortCode: "aaaa-bbbb-cccc"},
			body:      `{"code":"invalid_token","error":"This link or code isn't valid. It may have expired, already been used, or been closed. Ask whoever sent it for a fresh one."}`,
			wantExact: "This device setup code isn't valid. It may have expired, already been used, or been cancelled. Open your dashboard under Devices to create a fresh one.\n  ⚠ " + alreadyUsedSecurityWarning,
		},
		{
			name:      "bare_short_code_immediate_fail",
			link:      &link.Link{Host: host, InviteToken: "hmp_aaaabbbbcccc", CodeHint: "", ShortCode: "aaaa-bbbb-cccc", IsPenCode: true},
			body:      `{"code":"invalid_token","error":"This link or code isn't valid. It may have expired, already been used, or been closed. Ask whoever sent it for a fresh one."}`,
			wantExact: "This code isn't valid. It may have expired, already been used, or been closed. Check for typos, or ask an admin for a fresh link or pen code.",
		},
		{
			name:      "bare_short_code_after_handle_required_stays_neutral",
			link:      &link.Link{Host: host, InviteToken: "hmp_aaaabbbbcccc", CodeHint: "", ShortCode: "aaaa-bbbb-cccc", IsPenCode: true},
			handle:    "alice",
			body:      `{"code":"invalid_token","error":"This link or code isn't valid. It may have expired, already been used, or been closed. Ask whoever sent it for a fresh one."}`,
			twoStep:   true,
			wantExact: "This code isn't valid. It may have expired, already been used, or been closed. Check for typos, or ask an admin for a fresh link or pen code.",
		},
	}

	for _, tc := range cases {
		respBody = tc.body
		twoStepBare = tc.twoStep
		_, err := redeemWithHandle(srv.Client(), tc.link, "https://home.meadow.pens.example.test", options{handle: tc.handle}, u)
		if err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
		if err.Error() != tc.wantExact {
			t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, err.Error(), tc.wantExact)
		}
		if strings.Contains(err.Error(), "was not accepted:") {
			t.Fatalf("%s: should drop old 'was not accepted:' prefix, got %q", tc.name, err.Error())
		}
	}
}
