//go:build cgo && (android || ios || hogman_mobile_cabi)

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCABIRoundTripsAndValidation(t *testing.T) {
	// 1. ParseLink C-ABI round-trip for invite, #d= device code, #c= pen code,
	//    bare <pen>/<code>, server-share rejection, and fragment leak resistance.
	for _, tc := range []struct {
		raw      string
		wantOK   bool
		wantKind string
	}{
		{"https://bobo.gate.example.com/join#t=secret123", true, "invite"},
		{"https://bobo.gate.example.com/join#k=key123", true, "device"},
		{"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8", true, "device"},
		{"https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8", true, "invite"},
		{"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8", true, "pen_code"},
		{"bobo/k7m4-p9x2-q3w8", true, "code"},
		{"https://bobo.gate.example.com/join#s=k7m4-p9x2-q3w8", false, ""},
		{"https://bobo.gate.example.com/join#k=key123&for=share", false, ""},
	} {
		out := callParseLink(tc.raw)
		var env struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
			Data  struct {
				Host string `json:"host"`
				Kind string `json:"kind"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("parseLink(%q) invalid JSON %q: %v", tc.raw, out, err)
		}
		if env.OK != tc.wantOK {
			t.Fatalf("parseLink(%q) ok=%v (err=%q), want %v", tc.raw, env.OK, env.Error, tc.wantOK)
		}
		if tc.wantOK && env.Data.Kind != tc.wantKind {
			t.Fatalf("parseLink(%q) kind=%q, want %q", tc.raw, env.Data.Kind, tc.wantKind)
		}
	}

	// Secret fragment must never leak in error strings on malformed URLs.
	const secret = "supersecrettoken987654"
	badOut := callParseLink("https://bobo.gate.example.com/\x7fjoin#t=" + secret)
	if strings.Contains(badOut, secret) {
		t.Fatalf("parseLink leaked secret fragment into C-ABI error: %q", badOut)
	}

	// 2. ListPens on empty dir returns ok:true with empty array.
	dir := t.TempDir()
	listOut := callListPens(dir)
	var listEnv struct {
		OK   bool  `json:"ok"`
		Data []any `json:"data"`
	}
	if err := json.Unmarshal([]byte(listOut), &listEnv); err != nil || !listEnv.OK || len(listEnv.Data) != 0 {
		t.Fatalf("listPens(empty) = %q (err=%v)", listOut, err)
	}

	// 3. Status & StopTunnel return valid JSON envelopes.
	for _, out := range []string{callStatus(), callStopTunnel()} {
		var stEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				State string `json:"state"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &stEnv); err != nil || !stEnv.OK || stEnv.Data.State != "disconnected" {
			t.Fatalf("status/stop = %q (err=%v)", out, err)
		}
	}

	// 4. Invalid key length and zone="." traversal are rejected cleanly across C-ABI.
	badKey := []byte{1, 2, 3}
	leaveBadKey := callLeave(dir, badKey, "bobo.pens.example.com", true)
	if !strings.HasPrefix(leaveBadKey, `{"ok":false`) {
		t.Fatalf("leave(bad key) = %q, want ok:false", leaveBadKey)
	}
	goodKey := make([]byte, 32)
	goodKey[0] = 42
	leaveDot := callLeave(dir, goodKey, ".", true)
	if !strings.HasPrefix(leaveDot, `{"ok":false`) {
		t.Fatalf("leave(zone='.') = %q, want ok:false rejection", leaveDot)
	}

	// 5. UpdateNetwork rejects malformed JSON and accepts valid IP list.
	if out := callUpdateNetwork("not-json", false); !strings.HasPrefix(out, `{"ok":false`) {
		t.Fatalf("updateNetwork(bad) = %q", out)
	}
	if out := callUpdateNetwork(`["1.1.1.1","8.8.8.8"]`, false); !strings.HasPrefix(out, `{"ok":true`) {
		t.Fatalf("updateNetwork(good) = %q", out)
	}
}

func TestCopyStateKeyRejectsInvalid(t *testing.T) {
	if _, err := testCopyStateKey(nil); err == nil {
		t.Fatal("expected error for nil key ptr")
	}
	if _, err := testCopyStateKey(make([]byte, 16)); err == nil {
		t.Fatal("expected error for 16-byte key")
	}
}

func TestCABIBuildModeRelease(t *testing.T) {
	if got := callIsDebugBuild(); got != 0 {
		t.Fatalf("hogman_is_debug_build() = %d in release build, want 0", got)
	}
}
