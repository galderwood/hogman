package penlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func makeClassifyTestTokens(t *testing.T) (seedToken, groupToken, seedPayload string) {
	t.Helper()
	var genesis [HashSize]byte
	for i := range genesis {
		genesis[i] = byte(0xb1 + i)
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x41 + i)
	}
	var err error
	seedToken, err = FormatJoinToken(JoinToken{
		Pen:            "demo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
		MemberSeed:     seed,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(seed): %v", err)
	}
	groupToken, err = FormatJoinToken(JoinToken{
		Pen:            "demo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(group): %v", err)
	}
	_, seedPayload, _ = strings.Cut(seedToken, ".")
	return seedToken, groupToken, seedPayload
}

func TestClassifyJoinInputKinds(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, seedPayload := makeClassifyTestTokens(t)
	sentinel := "SECRET_SENTINEL_NEVER_ECHO"

	t.Run("seed_token_and_quoted_form", func(t *testing.T) {
		for _, in := range []string{seedToken, "'" + seedToken + "'", `"` + seedToken + `"`, "\u201c" + seedToken + "\u201d"} {
			kind, tok, err := ClassifyJoinInput(in)
			if err != nil || kind != JoinInputPenLockSeed || tok == nil || !tok.HasSeed() {
				t.Fatalf("ClassifyJoinInput(%q) = (%v, %+v, %v), want JoinInputPenLockSeed", in, kind, tok, err)
			}
			tok.Zeroize()
		}
	})

	t.Run("group_token", func(t *testing.T) {
		kind, tok, err := ClassifyJoinInput(groupToken)
		if err != nil || kind != JoinInputPenLockGroup || tok == nil || tok.HasSeed() {
			t.Fatalf("ClassifyJoinInput(group) = (%v, %+v, %v), want JoinInputPenLockGroup", kind, tok, err)
		}
		tok.Zeroize()
	})

	t.Run("legacy_inputs", func(t *testing.T) {
		legacy := []string{
			"",
			"https://demo.gate.example.com/join#t=abc123",
			"https://demo.gate.example.com/join#c=k7m4-p9x2-q3w8",
			"https://demo.gate.example.com/join#d=k7m4-p9x2-q3w8",
			"https://demo.gate.example.com/join#k=xyz&for=share",
			"https://demo.gate.example.com/join/index.html#t=abc123",
			"https://demo.gate.example.com/start/v1.2",
			"demo/k7m4-p9x2-q3w8",
			"staging.example.com:8443/k7m4-p9x2-q3w8",
			"notacommand",
			"/abs/path/file.txt",
			"./rel/file.txt",
			"~/home/file.txt",
		}
		for _, in := range legacy {
			kind, tok, err := ClassifyJoinInput(in)
			if kind != JoinInputLegacy || tok != nil || err != nil {
				t.Errorf("ClassifyJoinInput(%q) = (%v, %+v, %v), want (JoinInputLegacy, nil, nil)", in, kind, tok, err)
			}
		}
	})

	t.Run("malformed_penlock_tokens_zero_echo", func(t *testing.T) {
		badLen31 := base64.RawURLEncoding.EncodeToString(make([]byte, 31))
		malformed := []string{
			"demo/k7m4-p9x2-q3w8." + sentinel,
			"demo/k7m4-p9x2-q3w8.",
			"demo/k7m4-p9x2-q3w8." + badLen31,
			seedToken + "=",
			seedToken + "#extra",
		}
		for _, in := range malformed {
			kind, tok, err := ClassifyJoinInput(in)
			if kind != JoinInputInvalidPenLock || tok != nil || !errors.Is(err, ErrInvalidJoinToken) {
				t.Errorf("ClassifyJoinInput(%q) = (%v, %+v, %v), want JoinInputInvalidPenLock + ErrInvalidJoinToken", in, kind, tok, err)
				continue
			}
			for _, secret := range []string{sentinel, seedToken, seedPayload} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked secret %q: %q", secret, err.Error())
				}
			}
		}
	})

	t.Run("disallowed_urls_zero_echo", func(t *testing.T) {
		disallowed := []struct {
			input string
			want  error
		}{
			{"hogman://join#m=" + sentinel, ErrDisallowedHogmanScheme},
			{"hogman:join/" + seedToken, ErrDisallowedHogmanScheme},
			{"https://demo.gate.example.com/join#m=" + sentinel, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join#member_seed=" + sentinel, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join#t=abc&MEMBER_SEED=" + sentinel, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join?member_seed=" + sentinel, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join#m=%ZZ" + sentinel, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join#" + seedToken, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join/" + seedToken, ErrDisallowedSeedURL},
			{"https://demo.gate.example.com/join/" + groupToken, ErrDisallowedSeedURL},
			{"http://demo.gate.example.com/join#m=" + sentinel, ErrDisallowedSeedURL},
		}
		for _, tc := range disallowed {
			kind, tok, err := ClassifyJoinInput(tc.input)
			if kind != JoinInputDisallowedURL || tok != nil || !errors.Is(err, tc.want) {
				t.Errorf("ClassifyJoinInput(%q) = (%v, %+v, %v), want JoinInputDisallowedURL + %v", tc.input, kind, tok, err, tc.want)
				continue
			}
			if uerr := RejectDisallowedSeedURL(tc.input); !errors.Is(uerr, tc.want) {
				t.Errorf("RejectDisallowedSeedURL(%q) = %v, want %v", tc.input, uerr, tc.want)
			}
			for _, secret := range []string{sentinel, seedToken, seedPayload} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("disallowed URL error leaked secret %q: %q", secret, err.Error())
				}
			}
		}
	})
}

func TestRejectSeedBearingArgvAndEchoGuards(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, seedPayload := makeClassifyTestTokens(t)

	for _, in := range []string{
		seedToken,
		"'" + seedToken + "'",
		seedToken + "==",
		"./" + seedToken,
		"/" + seedToken,
		"~" + seedToken,
		"-" + seedToken,
	} {
		if err := RejectSeedBearingArgv(in); !errors.Is(err, ErrSeedBearingArgv) {
			t.Errorf("RejectSeedBearingArgv(%q) = %v, want ErrSeedBearingArgv", in, err)
		}
	}

	for _, in := range []string{
		groupToken,
		"'" + groupToken + "'",
		"demo/k7m4-p9x2-q3w8",
		"https://demo.gate.example.com/join#t=abc123",
	} {
		if err := RejectSeedBearingArgv(in); err != nil {
			t.Errorf("RejectSeedBearingArgv(%q) = %v, want nil", in, err)
		}
	}

	if !MayContainSecretInput(seedToken) || !MayContainSecretInput("https://demo.gate.example.com/join#t=abc") {
		t.Fatal("expected secret-bearing inputs to be flagged by MayContainSecretInput")
	}
	if MayContainSecretInput("status") {
		t.Fatal("plain command word must not be flagged by MayContainSecretInput")
	}
	if !MsgEchoesSecretInput([]string{seedToken}, "unknown flag: "+seedPayload) {
		t.Fatal("expected MsgEchoesSecretInput to detect echoed payload suffix")
	}
	if MsgEchoesSecretInput([]string{seedToken}, "invalid usage") {
		t.Fatal("expected MsgEchoesSecretInput to return false when message has no secret")
	}
}
