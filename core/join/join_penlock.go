package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const (
	errSeedBearingArgvMsg = "refusing seed-bearing Pen Lock invite token in command arguments (member invite codes must only be used with 'hogman join')."

	errDisallowedSeedURLMsg = "refusing URL carrying a Pen Lock invite or member seed: locked-pen invites are never URLs.\n" +
		"  Run 'hogman join [code]' (or pipe the non-URL token via '--link-stdin')."

	errDisallowedHogmanSchemeMsg = "refusing hogman:// URL: Pen Lock invites are non-URL tokens, never custom-scheme URLs.\n" +
		"  Run 'hogman join [code]' (or pipe the token via '--link-stdin')."
)

func wrapDesktopPenLockInputErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, penlock.ErrDisallowedHogmanScheme):
		return usageErrorf("%s", errDisallowedHogmanSchemeMsg)
	case errors.Is(err, penlock.ErrDisallowedSeedURL):
		return usageErrorf("%s", errDisallowedSeedURLMsg)
	case errors.Is(err, penlock.ErrSeedBearingArgv):
		return usageErrorf("%s", errSeedBearingArgvMsg)
	default:
		return usageErrorf("%v", err)
	}
}

// ClassifyJoinInput detects whether raw is a Pen Lock non-URL join token
// (<pen>/<code>.<b64>) and parses it via penlock.ClassifyJoinInput.
//
// Legacy unlocked inputs (https://... URLs, bare <pen>/<code> codes without
// a dot-delimited payload, or unrelated words) return (false, nil, nil) so
// legacy unlocked join behavior stays untouched.
//
// Malformed Pen Lock tokens (containing '/' followed by '.' after '/', without
// a URL scheme) return (true, nil, err) without ever echoing raw or any secret.
func ClassifyJoinInput(raw string) (isPenLock bool, tok *penlock.JoinToken, err error) {
	kind, tok, err := penlock.ClassifyJoinInput(raw)
	switch kind {
	case penlock.JoinInputLegacy:
		return false, nil, nil
	case penlock.JoinInputPenLockGroup, penlock.JoinInputPenLockSeed:
		return true, tok, nil
	case penlock.JoinInputDisallowedURL:
		return true, nil, wrapDesktopPenLockInputErr(err)
	default:
		return true, nil, clierr.Errorf("%v", err)
	}
}

// RejectSeedBearingArgv returns a *clierr.UsageError (exit code 2) if raw is:
//   - a seed-bearing Pen Lock token (<pen>/<code>.<64B-rawurl-b64>), or
//   - a hogman:// or http(s):// URL attempting to carry a Pen Lock invite or
//     member seed (#m=, member_seed=, or embedded Pen Lock token).
//
// Error messages never echo raw or any secret bytes. Seed-less group tokens
// (<pen>/<code>.<32B-rawurl-b64>) and legacy unlocked links/codes return nil.
func RejectSeedBearingArgv(raw string) error {
	return wrapDesktopPenLockInputErr(penlock.RejectSeedBearingArgv(raw))
}

// RejectDisallowedSeedURL rejects hogman:// custom-scheme URLs and any URL
// carrying a Pen Lock member seed (#m=, member_seed=) or embedded Pen Lock
// token, regardless of whether the input arrived via argv, stdin, or prompt.
// Never echoes raw.
func RejectDisallowedSeedURL(raw string) error {
	return wrapDesktopPenLockInputErr(penlock.RejectDisallowedSeedURL(raw))
}

func hasURLScheme(s string) bool {
	return penlock.HasURLScheme(s)
}

// mayContainSecretArg reports whether an argument might carry a secret token
// or URL fragment and therefore must never be echoed back in error output (M5).
func mayContainSecretArg(raw string) bool {
	return penlock.MayContainSecretInput(raw)
}

// redactSecretArg returns "[redacted]" when raw may contain a secret token or
// URL fragment so CLI error paths never echo secret material to stderr.
func redactSecretArg(raw string) string {
	if mayContainSecretArg(raw) {
		return "[redacted]"
	}
	return raw
}

// msgEchoesSecretArg reports whether a Cobra/pflag error string contains any
// secret-bearing CLI argument so runCLI never echoes secrets on flag typos.
func msgEchoesSecretArg(args []string, msg string) bool {
	return penlock.MsgEchoesSecretInput(args, msg)
}

// joinPenLock executes the non-URL Pen Lock join ceremony:
//   - Never opens or constructs a browser URL containing secrets.
//   - For seed-bearing tokens (<pen>/<code>.<64B>), fetches the strictly scoped
//     pre-mesh bootstrap bundle via POST /hogman/v1/pen-lock/bootstrap, verifies
//     the MemberDelegation binds the local member_seed public key to the pen,
//     redeems the invite, and stages 0600 member_priv.key + pending_penlock_join.json
//     so agent.Run pins genesis_aum_hash and submits SigRotation NKS + DeviceAttestation.
//   - For seed-less group tokens (<pen>/<code>.<32B>), stages pending_penlock_join.json
//     with genesis_aum_hash so agent.Run enforces non-first genesis pinning.
func joinPenLock(tok *penlock.JoinToken, o options, u *ui.UI) error {
	client, err := penapi.ControlClient(o.controlCA)
	if err != nil {
		if tok != nil {
			tok.Zeroize()
		}
		return err
	}
	return joinPenLockWithClient(tok, client, o, u)
}

func joinPenLockWithClient(tok *penlock.JoinToken, client *http.Client, o options, u *ui.UI) error {
	if tok == nil {
		return errorf("invalid Pen Lock join token")
	}
	defer tok.Zeroize()

	l, err := link.ParseWithGateDomain(tok.Pen+"/"+tok.Code, o.gateDomain)
	if err != nil {
		return errorf("invalid Pen Lock join token pen/code: %v", err)
	}
	u.Step("Checking the network at %s", l.Host)
	checkSpin := u.Spin("Checking %s", l.Host)
	n, err := penapi.FetchNetwork(client, l.Host)
	checkSpin.Stop()
	if err != nil {
		return err
	}
	u.Note("network: %s (Pen Lock pinned)", n.Zone)

	pending := &agent.PendingPenLockJoin{
		PenZone:        n.Zone,
		GenesisAUMHash: hex.EncodeToString(tok.GenesisAUMHash[:]),
	}
	var memberPriv ed25519.PrivateKey
	defer func() {
		if len(memberPriv) > 0 {
			clear(memberPriv)
		}
	}()

	// M-4: defer BootstrapPreMesh into acquireKey (after --dry-run, already-enrolled
	// check, and confirmPenLockOwnerKeyDestruction) so cancelling or dry-running
	// never consumes the single-use invite_penlock_bundles row.
	if tok.HasSeed() {
		l.IsPenCode = false
		memberSeed := tok.MemberSeed
		defer clear(memberSeed[:])
		tokCode := tok.Code
		bootstrapped := false
		o.preparePenLockBootstrap = func(opts *options) error {
			if bootstrapped {
				return nil
			}
			u.Step("Fetching Pen Lock pre-mesh bootstrap bundle")
			bctx, bcancel := context.WithTimeout(context.Background(), 20*time.Second)
			bundle, berr := penlockrt.BootstrapPreMesh(bctx, client, l.Host, tokCode)
			bcancel()
			if berr != nil {
				return errorf("Pen Lock pre-mesh bootstrap failed: %v", berr)
			}
			if bundle.PenZone != n.Zone {
				return errorf("Pen Lock bootstrap zone mismatch (%s != %s)", bundle.PenZone, n.Zone)
			}
			delRaw, err := base64.StdEncoding.DecodeString(bundle.MemberDelegation)
			if err != nil {
				return errorf("Pen Lock bootstrap returned malformed delegation")
			}
			del, err := penlock.DecodeMemberDelegation(delRaw)
			if err != nil {
				return errorf("Pen Lock bootstrap delegation schema error: %v", err)
			}
			priv := ed25519.NewKeyFromSeed(memberSeed[:])
			memberPub := priv.Public().(ed25519.PublicKey)
			if del.PenZone != n.Zone || del.MemberID != bundle.MemberUID || del.Handle != bundle.Handle || !bytes.Equal(del.MemberPubKey, memberPub) {
				clear(priv)
				return errorf("Pen Lock bootstrap delegation does not match this invite token")
			}
			memberPriv = priv
			pending.MemberUID = bundle.MemberUID
			pending.Handle = bundle.Handle
			pending.SigCredential = bundle.SigCredential
			pending.MemberDelegation = bundle.MemberDelegation
			if opts != nil {
				opts.handle = bundle.Handle
			}
			bootstrapped = true
			return nil
		}
	}

	o.stagePenLock = func(dir string) error {
		if len(memberPriv) > 0 {
			if err := penlockrt.SaveMemberPrivateKey(dir, memberPriv); err != nil {
				return err
			}
		}
		return agent.SavePendingPenLockJoin(dir, pending)
	}
	return joinAlongside(l, n, client, o, "the pen's own small connection (Pen Lock verified): HTTPS to the pen and nothing else", u)
}
