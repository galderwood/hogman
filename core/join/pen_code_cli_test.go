package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestPenCodeCLIRejectsShare(t *testing.T) {
	// Passing a pen code, server link, or --code to `hogman share` must refuse
	// immediately and guide users to `hogman join --server <code>`.
	cases := [][]string{
		{"share", "blog", "8080", "bobo/k7m4-p9x2-q3w8"},
		{"share", "blog", "8080", "https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8"},
		{"share", "--private-name", "8080", "bobo/k7m4-p9x2-q3w8"},
		{"share", "blog", "8080", "--code", "bobo/k7m4-p9x2-q3w8"},
		{"share", "--private-name", "8080", "--code", "bobo/k7m4-p9x2-q3w8"},
	}
	for _, args := range cases {
		var out bytes.Buffer
		u := &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out}
		h := cliHandlers{
			ui:     u,
			out:    &out,
			errOut: &out,
		}
		cmd := newRootCmd(h)
		cmd.SetArgs(args)
		err := cmd.Execute()
		if err == nil {
			t.Fatalf("hogman %v succeeded, want server-setup guidance error", args)
		}
		if !strings.Contains(err.Error(), "hogman join --server") {
			t.Fatalf("hogman %v error = %q, want hogman join --server guidance", args, err.Error())
		}
	}
}

func TestPenCodeTopLevelDispatchAndFlags(t *testing.T) {
	// Verify `hogman join <pen/code>` dispatches cleanly with `--yes` and
	// `--gate-domain` preserved, while bare root `hogman <pen/code>` refuses
	// and guides users to `hogman join` / `hogman join --server`.
	for _, tc := range []struct {
		name     string
		args     []string
		wantRaw  string
		wantYes  bool
		wantGate string
	}{
		{
			name:     "join with bare pen code and gate-domain",
			args:     []string{"join", "--yes", "--gate-domain", "gate.staging.example", "bobo/k7m4-p9x2-q3w8"},
			wantRaw:  "bobo/k7m4-p9x2-q3w8",
			wantYes:  true,
			wantGate: "gate.staging.example",
		},
		{
			name:    "join with explicit host pen code",
			args:    []string{"join", "staging.example.com:8443/k7m4-p9x2-q3w8"},
			wantRaw: "staging.example.com:8443/k7m4-p9x2-q3w8",
		},
		{
			name:    "join with bare device code and trailing --yes",
			args:    []string{"join", "bobo/k7m4-p9x2-q3w8", "--yes"},
			wantRaw: "bobo/k7m4-p9x2-q3w8",
			wantYes: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotRaw string
			var gotOpts options
			var called bool
			var out bytes.Buffer
			h := cliHandlers{
				ui:     &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out},
				out:    &out,
				errOut: &out,
				join: func(raw string, o options) error {
					called = true
					gotRaw = raw
					gotOpts = o
					return nil
				},
			}
			cmd := newRootCmd(h)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("Execute(%v): %v", tc.args, err)
			}
			if !called || gotRaw != tc.wantRaw || gotOpts.yes != tc.wantYes || gotOpts.gateDomain != tc.wantGate {
				t.Fatalf("called=%v raw=%q opts={yes:%v gate:%q}, want raw=%q yes=%v gate=%q",
					called, gotRaw, gotOpts.yes, gotOpts.gateDomain, tc.wantRaw, tc.wantYes, tc.wantGate)
			}
		})
	}

	// Bare top-level pen code without `join` refuses cleanly with `hogman join` / `hogman join --server` guidance.
	{
		var out bytes.Buffer
		cmd := newRootCmd(cliHandlers{ui: &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out}, out: &out, errOut: &out})
		cmd.SetArgs([]string{"bobo/k7m4-p9x2-q3w8"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "hogman join [code]") || !strings.Contains(err.Error(), "hogman join --server [code]") {
			t.Fatalf("bare top-level pen code err = %v, want hogman join / join --server guidance", err)
		}
		if strings.Contains(err.Error(), "--member") || strings.Contains(err.Error(), "--device") {
			t.Fatalf("bare top-level pen code err must not mention removed --member/--device flags: %v", err)
		}
	}

	// Non-pen-code unknown single arg must still error as unknown command.
	var out bytes.Buffer
	cmd := newRootCmd(cliHandlers{ui: &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out}, out: &out, errOut: &out})
	cmd.SetArgs([]string{"notacommand"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("unknown arg err = %v, want unknown command", err)
	}
}

func TestRedeemWithHandleNetworkFullDoesNotLoopAndHandleTakenHintsAddDevice(t *testing.T) {
	t.Run("network_full exits immediately without re-prompting", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "this network cannot accept new members right now",
				"code":  "network_full",
			})
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		var out bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader("alice\nbob\n"),
			Out:          &out,
			Err:          &out,
			IsTerminalFn: func() bool { return true },
		}
		l := &link.Link{Host: host, InviteToken: "hmp_k7m4p9x2q3w8", IsPenCode: true}
		_, err := redeemWithHandle(srv.Client(), l, "https://home.bobo.pens.hogman.test", options{}, u)
		if err == nil {
			t.Fatal("expected error on 409 network_full")
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1 (must not re-prompt loop on network_full)", attempts.Load())
		}
		if !strings.Contains(err.Error(), "cannot accept new members") {
			t.Fatalf("err = %q, want network_full message", err.Error())
		}
	})

	t.Run("handle_taken prints Add a device hint and re-prompts cleanly", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": `handle "alice" is already taken`,
					"code":  "handle_taken",
				})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(penapi.Enrolment{
				Handle:  "alice2",
				AuthKey: "hskey-auth-test",
			})
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		var out bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader("alice\nalice2\n"),
			Out:          &out,
			Err:          &out,
			IsTerminalFn: func() bool { return true },
		}
		l := &link.Link{Host: host, InviteToken: "hmp_k7m4p9x2q3w8", IsPenCode: true}
		en, err := redeemWithHandle(srv.Client(), l, "https://home.bobo.pens.hogman.test", options{}, u)
		if err != nil {
			t.Fatalf("redeemWithHandle second attempt failed: %v", err)
		}
		if en.Handle != "alice2" || attempts.Load() != 2 {
			t.Fatalf("en=%+v attempts=%d", en, attempts.Load())
		}
		if !strings.Contains(out.String(), "Add a device") || !strings.Contains(out.String(), "https://home.bobo.pens.hogman.test") {
			t.Fatalf("output missing Add a device + portal hint:\n%s", out.String())
		}
	})

	t.Run("pen code join proceeds without interactive y/N confirmation", func(t *testing.T) {
		cfgHome := t.TempDir()
		t.Setenv("HOME", cfgHome)
		t.Setenv("XDG_CONFIG_HOME", cfgHome)
		t.Setenv("APPDATA", cfgHome)
		t.Setenv("LOCALAPPDATA", cfgHome)

		netPayload, err := json.Marshal(map[string]any{
			"zone":         "bobo.pens.example.com",
			"login_server": "https://bobo.gate.example.com",
			"cert_mode":    "public",
			"portal":       "https://home.bobo.pens.example.com",
			"dns_server":   "100.64.0.1",
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			raw  string
		}{
			{name: "bare pen code", raw: "bobo/k7m4-p9x2-q3w8"},
			{name: "pen code URL", raw: "https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var redeemCalls atomic.Int32
				client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					switch r.URL.String() {
					case "https://bobo.gate.example.com/hogman/v1/network":
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       io.NopCloser(bytes.NewReader(netPayload)),
							Header:     http.Header{"Content-Type": {"application/json"}},
						}, nil
					case "https://bobo.gate.example.com/hogman/v1/redeem":
						redeemCalls.Add(1)
						return &http.Response{
							StatusCode: http.StatusConflict,
							Body:       io.NopCloser(strings.NewReader(`{"error":"this network cannot accept new members right now","code":"network_full"}`)),
							Header:     http.Header{"Content-Type": {"application/json"}},
						}, nil
					default:
						return &http.Response{
							StatusCode: http.StatusNotFound,
							Body:       io.NopCloser(strings.NewReader("")),
							Header:     make(http.Header),
						}, nil
					}
				})}

				l, err := link.ParseWithGateDomain(tc.raw, "gate.example.com")
				if err != nil {
					t.Fatalf("ParseWithGateDomain(%q): %v", tc.raw, err)
				}
				var out bytes.Buffer
				u := &ui.UI{
					In:           strings.NewReader("n\n"),
					Out:          &out,
					Err:          &out,
					IsTerminalFn: func() bool { return true },
				}
				err = joinParsed(l, options{handle: "alice"}, client, u)
				if err == nil || !strings.Contains(err.Error(), "cannot accept new members") {
					t.Fatalf("joinParsed(%q) err = %v, want network_full after proceeding directly to redeem", tc.raw, err)
				}
				if redeemCalls.Load() != 1 {
					t.Fatalf("redeemCalls = %d, want 1", redeemCalls.Load())
				}
				if strings.Contains(out.String(), "[y/N]") || strings.Contains(out.String(), "Join bobo.pens.example.com via") {
					t.Fatalf("unexpected interactive join confirmation prompt in output:\n%s", out.String())
				}
			})
		}
	})
}

func TestShareCodeFlagAndOneStepDeviceCodeRedeem(t *testing.T) {
	// 1. Legacy `--code` and removed `--link-stdin` on `hogman share` fail closed cleanly.
	t.Run("share rejects legacy --code and --link-stdin", func(t *testing.T) {
		var out bytes.Buffer
		u := &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out}
		h := cliHandlers{ui: u, out: &out, errOut: &out}
		for _, args := range [][]string{
			{"share", "photos", "8080", "--code", "bobo/k7m4-p9x2-q3w8"},
			{"share", "--private-name", "8080", "--code", "bobo/k7m4-p9x2-q3w8"},
		} {
			c := newRootCmd(h)
			c.SetArgs(args)
			err := c.Execute()
			if err == nil || !strings.Contains(err.Error(), "hogman join --server") {
				t.Fatalf("share %v = %v, want hogman join --server guidance", args, err)
			}
		}
		for _, args := range [][]string{
			{"share", "photos", "8080", "--link-stdin"},
			{"share", "--private-name", "8080", "--link-stdin"},
		} {
			c := newRootCmd(h)
			c.SetArgs(args)
			if err := c.Execute(); err == nil {
				t.Fatalf("expected error for removed --link-stdin on %v", args)
			}
		}
	})

	// 2. `#d=` device code redeems in one step without prompting for a handle, and refuses server kind.
	t.Run("one-step #d= device code redeem and bare pen/code probe", func(t *testing.T) {
		var gotPurposes []string
		var gotHandles []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Token   string `json:"token"`
				Handle  string `json:"handle"`
				Purpose string `json:"purpose"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotPurposes = append(gotPurposes, req.Purpose)
			gotHandles = append(gotHandles, req.Handle)
			w.Header().Set("Content-Type", "application/json")
			if req.Token == "hmo_k7m4p9x2q3w8" {
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(penapi.Enrolment{
					Handle:  "alice",
					Kind:    "personal",
					AuthKey: "hskey-dev-1",
				})
				return
			}
			if req.Handle == "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "choose a handle",
					"code":  "handle_required",
				})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(penapi.Enrolment{
				Handle:  req.Handle,
				Kind:    "personal",
				AuthKey: "hskey-pen-2",
			})
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		var out bytes.Buffer
		// Non-terminal UI proves #d= does not prompt for handle.
		u := &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out, IsTerminalFn: func() bool { return false }}
		l, err := link.Parse("https://" + host + "/join#d=k7m4-p9x2-q3w8")
		if err != nil {
			t.Fatal(err)
		}
		en, err := redeemWithHandle(srv.Client(), l, "", options{}, u)
		if err != nil || en.Handle != "alice" || en.AuthKey != "hskey-dev-1" {
			t.Fatalf("#d= redeem: en=%+v err=%v", en, err)
		}
		if len(gotPurposes) != 1 || gotPurposes[0] != "personal" || gotHandles[0] != "" {
			t.Fatalf("unexpected #d= request: purposes=%v handles=%v", gotPurposes, gotHandles)
		}

		// Bare <host>/<code> probes empty handle -> gets 400 handle_required -> prompts and succeeds.
		u2 := &ui.UI{In: strings.NewReader("bob\n"), Out: &out, Err: &out, IsTerminalFn: func() bool { return true }}
		l2, err := link.Parse(host + "/k7m4-p9x2-q3w9")
		if err != nil {
			t.Fatal(err)
		}
		en2, err := redeemWithHandle(srv.Client(), l2, "", options{}, u2)
		if err != nil || en2.Handle != "bob" || en2.AuthKey != "hskey-pen-2" {
			t.Fatalf("bare code redeem: en=%+v err=%v", en2, err)
		}
		if len(gotHandles) != 3 || gotHandles[1] != "" || gotHandles[2] != "bob" {
			t.Fatalf("unexpected bare code probe sequence: handles=%v", gotHandles)
		}
	})
}
