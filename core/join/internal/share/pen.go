package share

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// PenConn describes a locally joined pen reachable through its loopback proxy.
type PenConn struct {
	Zone        string
	Proxy       string
	ControlCA   string
	LoginServer string
}

// MyPens finds the pens this computer is on in the default config directory.
func MyPens() []PenConn {
	return MyPensIn(state.ConfigBase())
}

// MyPensIn finds the pens installed under configBase.
func MyPensIn(configBase string) []PenConn {
	scanned := state.ScanInstalledPens(configBase)
	out := make([]PenConn, 0, len(scanned.Pens))
	for _, p := range scanned.Pens {
		out = append(out, PenConn{
			Zone:        p.Zone,
			Proxy:       p.Config.ProxyURL(),
			ControlCA:   p.Config.ControlCA,
			LoginServer: p.Config.LoginServer,
		})
	}
	return out
}

// MemberClient talks to the pen's home page as this computer's member.
func (p *PenConn) MemberClient() (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if p.Proxy != "" {
		pu, err := url.Parse(p.Proxy)
		if err != nil || pu == nil || pu.Host == "" {
			return nil, clierr.Errorf("invalid local proxy URL %q", p.Proxy)
		}
		tr.Proxy = http.ProxyURL(pu)
		tr.DialContext = loopbackdns.NewDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
	}
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr}, nil
}

// EffectivePenQuery returns the validated --pen flag value, falling back to
// HOGMAN_PEN when --pen is empty, and reports whether HOGMAN_PEN supplied it.
func EffectivePenQuery(flagVal string) (query string, fromEnv bool, err error) {
	if raw := strings.TrimSpace(flagVal); raw != "" {
		q, err := link.ValidatePenQuery(raw)
		return q, false, err
	}
	if raw := strings.TrimSpace(os.Getenv("HOGMAN_PEN")); raw != "" {
		q, err := link.ValidatePenQuery(raw)
		return q, true, err
	}
	return "", false, nil
}

// HostedOnlyPen describes a pen for which this computer hosts one or more
// server-key shares without being joined as a personal device.
type HostedOnlyPen struct {
	Zone        string
	LoginServer string
	Sites       []string
}

// HostedOnlyPens finds pens with local shares under state.SharesBase() that
// are not in joined.
func HostedOnlyPens(joined []PenConn) []HostedOnlyPen {
	return HostedOnlyPensIn(state.SharesBase(), joined)
}

// HostedOnlyPensIn finds pens with local shares under sharesBase that are not
// in joined, sorted deterministically by zone and site name.
func HostedOnlyPensIn(sharesBase string, joined []PenConn) []HostedOnlyPen {
	joinedSet := make(map[string]bool, len(joined))
	for _, p := range joined {
		joinedSet[p.Zone] = true
	}
	byZone := map[string]*HostedOnlyPen{}
	for _, dir := range state.AllSharesIn(sharesBase, "") {
		c, err := state.LoadShare(dir)
		if err != nil || c.Zone == "" || joinedSet[c.Zone] {
			continue
		}
		h, ok := byZone[c.Zone]
		if !ok {
			h = &HostedOnlyPen{Zone: c.Zone, LoginServer: c.LoginServer}
			byZone[c.Zone] = h
		}
		if h.LoginServer == "" && c.LoginServer != "" {
			h.LoginServer = c.LoginServer
		}
		if c.Name != "" {
			h.Sites = append(h.Sites, c.Name)
		}
	}
	out := make([]HostedOnlyPen, 0, len(byZone))
	for _, h := range byZone {
		sort.Strings(h.Sites)
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Zone < out[j].Zone })
	return out
}

func formatHostedOnlySummary(h HostedOnlyPen) string {
	if len(h.Sites) == 0 {
		return h.Zone
	}
	return fmt.Sprintf("%s (hosting: %s)", h.Zone, strings.Join(h.Sites, ", "))
}

// ResolvePenConn picks a single joined pen using --pen, HOGMAN_PEN, sole pen,
// or an interactive TTY picker when multiple pens are installed.
func ResolvePenConn(pens []PenConn, want string, u *ui.UI) (*PenConn, error) {
	return ResolvePenConnWithHosted(pens, nil, want, u)
}

// ResolvePenConnWithHosted picks a single joined pen and explains hosted-only
// pens (pens that only have local server-key shares on this computer) without
// ever reusing a site's server key for a new site.
func ResolvePenConnWithHosted(pens []PenConn, hostedOnly []HostedOnlyPen, want string, u *ui.UI) (*PenConn, error) {
	sorted := make([]PenConn, len(pens))
	copy(sorted, pens)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Zone < sorted[j].Zone })

	sortedHosted := make([]HostedOnlyPen, len(hostedOnly))
	copy(sortedHosted, hostedOnly)
	sort.Slice(sortedHosted, func(i, j int) bool { return sortedHosted[i].Zone < sortedHosted[j].Zone })

	query, fromEnv, err := EffectivePenQuery(want)
	if err != nil {
		return nil, err
	}
	if query != "" {
		var matches []PenConn
		for _, p := range sorted {
			if link.PenMatchesQuery(p.Zone, p.LoginServer, query) {
				matches = append(matches, p)
			}
		}
		switch len(matches) {
		case 1:
			if fromEnv {
				u.Note("using pen %s (from HOGMAN_PEN)", matches[0].Zone)
			}
			return &matches[0], nil
		case 0:
			var hostedMatches []HostedOnlyPen
			for _, h := range sortedHosted {
				if link.PenMatchesQuery(h.Zone, h.LoginServer, query) {
					hostedMatches = append(hostedMatches, h)
				}
			}
			if len(hostedMatches) == 1 {
				z := hostedMatches[0].Zone
				return nil, clierr.Errorf("this computer only shares items for %s (not joined as a personal device).\n"+
					"  To connect or share from this computer, open your dashboard (https://my.<handle>.%s or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer.",
					z, z)
			}
			if len(hostedMatches) > 1 {
				zs := make([]string, len(hostedMatches))
				for i, h := range hostedMatches {
					zs[i] = h.Zone
				}
				return nil, clierr.Errorf("this computer only shares items for %s (not joined as a personal device).\n"+
					"  To connect or share from this computer, open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer.",
					strings.Join(zs, ", "))
			}
			if len(sorted) == 0 {
				return nil, clierr.Errorf("this computer isn't joined to %s (no joined pens).\n"+
					"  To share on another pen without joining this computer, open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer.", query)
			}
			zs := make([]string, len(sorted))
			for i, p := range sorted {
				zs[i] = p.Zone
			}
			return nil, clierr.Errorf("this computer isn't joined to %s (joined pens: %s).\n"+
				"  To share on another pen without joining this computer, open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer.", query, strings.Join(zs, ", "))
		default:
			zs := make([]string, len(matches))
			for i, p := range matches {
				zs[i] = p.Zone
			}
			return nil, clierr.Errorf("%q matches more than one pen (%s); pass the full zone name with --pen", query, strings.Join(zs, ", "))
		}
	}

	switch len(sorted) {
	case 0:
		msg := "this computer isn't joined to a pen as a personal device yet.\n" +
			"  To connect or share on a pen, open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer."
		if len(sortedHosted) > 0 {
			parts := make([]string, 0, len(sortedHosted))
			for _, h := range sortedHosted {
				parts = append(parts, formatHostedOnlySummary(h))
			}
			msg += "\n  Hosted-only pens here: " + strings.Join(parts, "; ") + " — manage shares from your dashboard (https://my.<handle>.<pen> or 'hogman ui')."
		}
		return nil, clierr.Errorf("%s", msg)
	case 1:
		return &sorted[0], nil
	}

	if u.IsTerminal() {
		u.Say("This computer is joined to these pens:")
		for i, p := range sorted {
			u.Say("  %d) %s", i+1, p.Zone)
		}
		if len(sortedHosted) > 0 {
			u.Say("")
			u.Say("Other pens this computer only hosts sites for (each site needs its own command):")
			for _, h := range sortedHosted {
				u.Say("  - %s", formatHostedOnlySummary(h))
			}
		}
		u.Say("")
		u.Say("Want to share on another pen? Open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer.")
		ans := strings.TrimSpace(u.Ask(fmt.Sprintf("  Choose a pen [1-%d] (Enter to cancel): ", len(sorted))))
		if ans == "" {
			return nil, clierr.Errorf("cancelled")
		}
		idx, err := strconv.Atoi(ans)
		if err != nil || idx < 1 || idx > len(sorted) {
			return nil, clierr.Errorf("cancelled: choose a number between 1 and %d (or pass --pen <name>)", len(sorted))
		}
		return &sorted[idx-1], nil
	}

	zs := make([]string, len(sorted))
	for i, p := range sorted {
		zs[i] = p.Zone
	}
	return nil, clierr.Errorf("this computer is on several pens (%s); pick one with --pen <name> or set HOGMAN_PEN", strings.Join(zs, ", "))
}

// ResolveZoneFilter resolves an optional --pen / HOGMAN_PEN query against
// installed share zones (returning "" when no filter is active).
func ResolveZoneFilter(dirs []string, want string, u *ui.UI) (string, error) {
	return ResolveZoneFilterIn(state.ConfigBase(), dirs, want, u)
}

func ResolveZoneFilterIn(configBase string, dirs []string, want string, u *ui.UI) (string, error) {
	query, fromEnv, err := EffectivePenQuery(want)
	if err != nil {
		return "", err
	}
	if query == "" {
		return "", nil
	}
	zoneHost := map[string]string{}
	for _, d := range dirs {
		if c, err := state.LoadShare(d); err == nil && c.Zone != "" {
			zoneHost[c.Zone] = c.LoginServer
		}
	}
	for _, p := range MyPensIn(configBase) {
		if _, ok := zoneHost[p.Zone]; !ok {
			zoneHost[p.Zone] = p.LoginServer
		}
	}
	var matches []string
	for z, ls := range zoneHost {
		if link.PenMatchesQuery(z, ls, query) {
			matches = append(matches, z)
		}
	}
	sort.Strings(matches)
	switch len(matches) {
	case 1:
		if fromEnv {
			u.Note("using pen %s (from HOGMAN_PEN)", matches[0])
		}
		return matches[0], nil
	case 0:
		if fromEnv {
			u.Note("using pen %s (from HOGMAN_PEN)", query)
		}
		// Fall back to validated lowercased DNS query so callers print "shares nothing on <q>".
		return query, nil
	default:
		return "", clierr.Errorf("%q matches more than one pen (%s); pass the full zone name with --pen", query, strings.Join(matches, ", "))
	}
}
