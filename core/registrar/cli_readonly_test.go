package main

import "testing"

func TestIsReadOnlyCLI(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"member", "list"}, true},
		{[]string{"invite", "list"}, true},
		{[]string{"device", "list"}, true},
		{[]string{"device", "keys"}, true},
		{[]string{"device", "keys", "--json"}, true},
		{[]string{"name", "list"}, true},
		{[]string{"audit"}, true},
		{[]string{"audit", "25"}, true},
		{[]string{"member", "add", "alice", "--role", "owner"}, false},
		{[]string{"member", "suspend", "alice"}, false},
		{[]string{"member", "resume", "alice"}, false},
		{[]string{"member", "kick", "alice"}, false},
		{[]string{"member", "role", "alice", "admin"}, false},
		{[]string{"invite", "create", "--role", "member"}, false},
		{[]string{"invite", "revoke", "1"}, false},
		{[]string{"device", "key", "alice", "personal"}, false},
		{[]string{"device", "key", "alice", "personal", "--ttl", "168h", "--replace-open"}, false},
		{[]string{"device", "key", "--replace-open", "alice", "personal", "--ttl=168h"}, false},
		{[]string{"device", "rm", "1"}, false},
		{[]string{"name", "claim", "alice", "blog", "1"}, false},
		{[]string{"name", "release", "blog"}, false},
		{[]string{"sync"}, false},
		{[]string{"sync", "--accept-drift"}, false},
		{[]string{}, false},
	}
	for _, tc := range cases {
		if got := isReadOnlyCLI(tc.args); got != tc.want {
			t.Errorf("isReadOnlyCLI(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}
