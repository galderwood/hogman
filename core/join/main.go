// Command hogman puts a device on a Hogman network in one step:
//
//	hogman 'https://bobo.gate.example.com/join#t=...'
//
// It verifies the network over this computer's built-in trusted certificates,
// redeems the invite (or uses the device key in the link), joins side by side
// with a local proxy for pen names only, and checks the portal loads over HTTPS.
package main

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/galderwood/hogman/core/internal/clierr"
	_ "github.com/galderwood/hogman/core/internal/tsnetguard"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

var version = "dev"

func errorf(f string, a ...any) error      { return clierr.Errorf(f, a...) }
func usageErrorf(f string, a ...any) error { return clierr.UsageErrorf(f, a...) }

type options struct {
	handle, hostname, controlCA string
	gateDomain                  string // join: optional override for bare <pen>/<code> gate domain
	yes, dryRun, noOpen         bool
	loopback                    bool   // ui: force temporary 127.0.0.1 loopback dashboard instead of opening https://admin-<id>.<parentZone>/
	jsonOut                     bool   // status/share list/doctor/audit-certs: machine-readable JSON on stdout
	includeExpired              bool   // audit-certs: also include expired certificates in output
	linkStdin                   bool   // join: read join link from stdin
	force                       bool   // leave/uninstall/share stop: override checks or clean up unreachable pen
	confirmDestroyOwnerKey      string // leave/re-enroll (non-TTY): exact pen zone to confirm destroying a local Pen Lock Owner key (N-4/SF-3)
	alongside                   bool   // accepted for old scripts; it's the only way now
	noService, noSystemProxy    bool
	allowDowngrade              bool   // update: explicitly allow rolling back to an older signed release
	pen                         string // share/update: which pen
	subPen                      string // share / share stop: optional sub-pen slug
	allowFragmentedUDP          bool   // share (port share): raise UDP payload ceiling from 1228B to 1472B
	confirmPort                 bool   // share (port share): explicitly confirm sensitive port (e.g., 11434, 25575)
	foreground                  bool   // join --server: stay attached to the terminal (Ctrl-C to stop)
	note                        string // share / join --server: one-line note for the pen directory
	noteSet                     bool
	privateName                 bool   // share: allocate a random private hostname on the registrar
	stateDir                    string // join --server / share: explicit state directory (sealed container/systemd deployments)
	enrollOnly                  bool   // join --server: enroll server state and exit 0 without starting a daemon
	upstreamHost                string // share: optional Host header override for unix:// upstreams
	upstreamCertSHA256          string // share: leaf SPKI SHA-256 fingerprint pin for an https:// upstream
	upstreamCA                  string // share: path to PEM CA file for an https:// upstream
	upstreamServerName          string // share: TLS ServerName (SNI/hostname) override for an https:// upstream
	identityHeaders             bool   // share: pass verified X-Hogman-* caller identity headers to local upstreams
	chromeID                    string // browser-setup: optional unpacked Chrome extension ID
	firefoxID                   string // browser-setup: optional Firefox Gecko extension ID
	noConsole                   bool   // join --server: shares-only without exposing remote machine console
	setPrimaryPen               string // join --server: promote a connected Pen Lock-enabled pen to primary console pen
	disconnectPen               string // internal: disconnect this machine from a connected server pen (used by leave)
	connectCode                 string // join --server: optional one-time setup code passed as positional argument
	joinServer                  bool   // join: connect an always-on computer as a shared host server
	leaveServer                 bool   // leave: remove only the --server host connection for the pen
	leaveDevice                 bool   // leave: remove only the personal device connection for the pen
	preparePenLockBootstrap     func(o *options) error
	stagePenLock                func(dir string) error
}

func main() {
	if nativehost.IsBinary(os.Args[0]) {
		os.Exit(nativehost.RunMain())
	}
	os.Exit(runCLI(os.Args[1:], defaultCLIHandlers()))
}

const alreadyUsedSecurityWarning = "If this one-time code was already used, someone else may have redeemed it — do NOT approve any unexpected pending computer or device; generate a new code instead."

func joinCommandUsageError() error {
	bin := cliBinaryName()
	return usageErrorf("use '%s join' to join a pen:\n"+
		"  %s join [code]            join as a personal browsing device\n"+
		"  %s join --server [code]   connect an always-on server to share folders and apps",
		bin, bin, bin)
}

func join(raw string, o options, u *ui.UI) error {
	if err := RejectDisallowedSeedURL(raw); err != nil {
		return err
	}
	if isPenLock, tok, err := ClassifyJoinInput(raw); err != nil {
		return err
	} else if isPenLock {
		return joinPenLock(tok, o, u)
	}
	l, err := link.ParseWithGateDomain(raw, o.gateDomain)
	if err != nil {
		return errorf("%v", err)
	}
	if l.ForShare || l.CodeHint == "s" {
		return errorf("That is a server setup code. Run: %s join --server <code>", cliBinaryName())
	}
	client, err := penapi.ControlClient(o.controlCA)
	if err != nil {
		return err
	}
	return joinParsed(l, o, client, u)
}

func joinParsed(l *link.Link, o options, client *http.Client, u *ui.UI) error {
	u.Step("Checking the network at %s", l.Host)
	checkSpin := u.Spin("Checking %s", l.Host)
	n, err := penapi.FetchNetwork(client, l.Host)
	checkSpin.Stop()
	if err != nil {
		return err
	}
	u.Note("network: %s", n.Zone)

	// One way in (D-11): the agent, which runs as this user and carries HTTPS to
	// the pen's names and nothing else. Joining through this computer's
	// Tailscale app was removed: it put every program on the pen and gave the
	// pen's control server this computer's DNS, a choice that should never be
	// one member's to make for the whole pen.
	if ts, err := platform.FindTailscale(); err == nil {
		if st, err := ts.Status(); err == nil && st.BackendState == "Running" && st.OnNetwork(n.Zone) {
			return errorf("this computer is on %s through its Tailscale app, which Hogman no longer uses.\n"+
				"  First get a fresh one-time link: open %s, press Add a device, copy the link.\n"+
				"  Then run hogman leave %s, and join with the fresh link.", n.Zone, n.Portal, n.Zone)
		}
	}
	return joinAlongside(l, n, client, o, "the pen's own small connection: HTTPS to the pen and nothing else", u)
}

func orAsk(h string) string {
	if h == "" {
		return "will ask"
	}
	return h
}

func redeemWithHandle(c *http.Client, l *link.Link, portal string, o options, u *ui.UI) (*penapi.Enrolment, error) {
	handle := strings.ToLower(strings.TrimSpace(o.handle))
	purpose := "personal"
	kindLabel := "invite"
	switch {
	case l.CodeHint == "d":
		kindLabel = "device code"
	case l.IsPenCode:
		kindLabel = "code"
	}

	// Personal device codes (#d=) never need a handle (member is bound
	// server-side). Bare <pen>/<code> codes without --handle are also probed
	// with an empty handle first so personal device codes redeem in one step
	// while invites and pen codes cleanly request a handle via handle_required.
	if l.CodeHint == "d" || (l.ShortCode != "" && l.CodeHint == "" && handle == "") {
		redeemSpin := u.Spin("Redeeming %s", kindLabel)
		en, err := penapi.RedeemWithPurpose(c, l.Host, l.InviteToken, "", purpose)
		redeemSpin.Stop()
		if err == nil {
			if en.Kind == "server" {
				return nil, errorf("That is a server setup code. Run: %s join --server <code>", cliBinaryName())
			}
			return en, nil
		}
		var re *penapi.RedeemError
		if errors.As(err, &re) && re.Code == "wrong_code_kind" {
			return nil, errorf("That is a server setup code. Run: %s join --server <code>", cliBinaryName())
		}
		if l.CodeHint == "d" || !errors.As(err, &re) || re.Status != 400 || re.Code != "handle_required" {
			if penapi.IsInvalidToken(err) {
				msg := penapi.FriendlyInvalidTokenMessage(l.CodeHint, l.IsPenCode, l.ForShare)
				if l.CodeHint == "d" {
					msg += "\n  ⚠ " + alreadyUsedSecurityWarning
				}
				return nil, errorf("%s", msg)
			}
			if errors.As(err, &re) {
				return nil, errorf("the %s was not accepted: %s", kindLabel, re.Msg)
			}
			return nil, err
		}
		kindLabel = "pen code"
	}

	for attempt := 0; ; attempt++ {
		if handle == "" {
			if !u.IsTerminal() {
				return nil, errorf("choose a name with --handle (lowercase letters, digits, dashes)")
			}
			handle = strings.ToLower(u.Ask("  Choose your name on the network (lowercase letters, digits, dashes): "))
		}
		if !link.HandleRE.MatchString(handle) {
			if o.handle != "" || !u.IsTerminal() {
				return nil, errorf("%q is not a valid name: 2-32 lowercase letters, digits or dashes, starting with a letter", handle)
			}
			u.Note("that is not a valid name")
			handle = ""
			continue
		}
		redeemSpin := u.Spin("Redeeming %s", kindLabel)
		en, err := penapi.RedeemWithPurpose(c, l.Host, l.InviteToken, handle, purpose)
		redeemSpin.Stop()
		var re *penapi.RedeemError
		if errors.As(err, &re) {
			if re.Code == "wrong_code_kind" {
				return nil, errorf("That is a server setup code. Run: %s join --server <code>", cliBinaryName())
			}
			isHandleTaken := re.Status == 409 && (re.Code == "handle_taken" || (re.Code == "" && strings.Contains(strings.ToLower(re.Msg), "is taken")))
			if isHandleTaken && o.handle == "" && u.IsTerminal() && attempt < 5 {
				u.Note("%s", re.Msg)
				if l.IsPenCode && portal != "" {
					u.Note("already in this network on another computer? Open %s there and click Add a device instead of using a pen code.", portal)
				}
				handle = ""
				continue
			}
			if isHandleTaken && l.IsPenCode && portal != "" {
				return nil, errorf("%s. Already in this network on another computer? Open %s there and click Add a device instead of using a pen code", re.Msg, portal)
			}
			if penapi.IsInvalidToken(err) {
				return nil, errorf("%s", penapi.FriendlyInvalidTokenMessage(l.CodeHint, l.IsPenCode, l.ForShare))
			}
			return nil, errorf("the %s was not accepted: %s", kindLabel, re.Msg)
		}
		if err == nil && en.Kind == "server" {
			return nil, errorf("That is a server setup code. Run: %s join --server <code>", cliBinaryName())
		}
		return en, err
	}
}
