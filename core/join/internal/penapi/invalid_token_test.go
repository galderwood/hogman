package penapi

import (
	"errors"
	"net/http"
	"testing"
)

func TestIsInvalidTokenAndFriendlyCopy(t *testing.T) {
	t.Parallel()

	// Matches new uniform 403 code="invalid_token" and legacy 403 "invite not valid".
	if !IsInvalidToken(&RedeemError{Status: http.StatusForbidden, Code: "invalid_token", Msg: "anything"}) {
		t.Fatal("expected IsInvalidToken true for 403 invalid_token")
	}
	if !IsInvalidToken(&RedeemError{Status: http.StatusForbidden, Code: "", Msg: "invite not valid"}) {
		t.Fatal("expected IsInvalidToken true for legacy 403 'invite not valid'")
	}

	// Must NOT match other redeem errors or non-403 statuses.
	nonMatches := []error{
		nil,
		errors.New("network timeout"),
		&RedeemError{Status: http.StatusForbidden, Code: "wrong_code_kind", Msg: "this is a server share code"},
		&RedeemError{Status: http.StatusBadRequest, Code: "handle_required", Msg: "choose a handle"},
		&RedeemError{Status: http.StatusConflict, Code: "handle_taken", Msg: "handle taken"},
		&RedeemError{Status: http.StatusTooManyRequests, Code: "", Msg: "too many failed attempts"},
		&RedeemError{Status: http.StatusInternalServerError, Code: "invalid_token", Msg: "bug"},
	}
	for _, err := range nonMatches {
		if IsInvalidToken(err) {
			t.Fatalf("IsInvalidToken(%v) = true, want false", err)
		}
	}

	cases := []struct {
		name      string
		codeHint  string
		isPenCode bool
		forShare  bool
		want      string
	}{
		{
			name:     "invite_i_hint",
			codeHint: "i",
			want:     "This invite isn't valid. It may have expired, already been used, or been cancelled. Ask whoever sent it for a fresh link.",
		},
		{
			name: "legacy_t_invite",
			want: "This invite isn't valid. It may have expired, already been used, or been cancelled. Ask whoever sent it for a fresh link.",
		},
		{
			name:      "pen_code_c_hint",
			codeHint:  "c",
			isPenCode: true,
			want:      "This pen code isn't valid. It may have expired, reached its join limit, or been closed. Ask an admin for the current pen code.",
		},
		{
			name:     "device_setup_d_hint",
			codeHint: "d",
			want:     "This device setup code isn't valid. It may have expired, already been used, or been cancelled. Open your dashboard under Devices to create a fresh one.",
		},
		{
			name:     "server_setup_s_hint",
			codeHint: "s",
			forShare: true,
			want:     "This share setup code isn't valid. It may have expired, already been used, or been cancelled. Open your dashboard → Connected computers → + Connect a computer to generate a fresh one.",
		},
		{
			name:      "server_setup_share_command_bare_code",
			isPenCode: true,
			forShare:  true,
			want:      "This share setup code isn't valid. It may have expired, already been used, or been cancelled. Open your dashboard → Connected computers → + Connect a computer to generate a fresh one.",
		},
		{
			name:      "bare_short_code",
			isPenCode: true,
			want:      "This code isn't valid. It may have expired, already been used, or been closed. Check for typos, or ask an admin for a fresh link or pen code.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FriendlyInvalidTokenMessage(tc.codeHint, tc.isPenCode, tc.forShare)
			if got != tc.want {
				t.Fatalf("got:\n  %q\nwant:\n  %q", got, tc.want)
			}
		})
	}
}
