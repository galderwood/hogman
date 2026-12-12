package share

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const maxWizardNoteRunes = 140

// WizardResult holds the validated selections from the interactive `hogman share`
// walkthrough.
type WizardResult struct {
	Name        string
	Target      string
	RawLink     string
	Pen         string
	PrivateName bool
	Note        string
	NoteSet     bool
}

// WizardDeps supplies injectable dependencies for testing RunWizard without
// touching real pen directories or live loopback ports.
type WizardDeps struct {
	ListPens       func() []PenConn
	ListHostedOnly func(joined []PenConn) []HostedOnlyPen
	DiscoverPorts  func(exclude map[int]bool) []DiscoveredPort
}

func (d *WizardDeps) listPens() []PenConn {
	if d != nil && d.ListPens != nil {
		return d.ListPens()
	}
	return MyPens()
}

func (d *WizardDeps) listHostedOnly(joined []PenConn) []HostedOnlyPen {
	if d != nil && d.ListHostedOnly != nil {
		return d.ListHostedOnly(joined)
	}
	if d != nil && d.ListPens != nil {
		return nil
	}
	return HostedOnlyPens(joined)
}

func (d *WizardDeps) discoverPorts(exclude map[int]bool) []DiscoveredPort {
	if d != nil && d.DiscoverPorts != nil {
		return d.DiscoverPorts(exclude)
	}
	return DiscoverLocalPorts(exclude)
}

// RunWizard interactively guides a terminal user through creating a share:
// pen or share-link selection, target discovery/entry, site name or private
// random name, and optional home-page description.
func RunWizard(o StartOptions, u *ui.UI, deps *WizardDeps) (*WizardResult, error) {
	if u == nil || !u.IsTerminal() {
		return nil, clierr.UsageErrorf("usage: hogman share <name> <target> ['<server link>']\n  (run 'hogman share --help' for more)")
	}

	res := &WizardResult{
		Pen:         o.Pen,
		PrivateName: o.PrivateName,
		Note:        o.Note,
		NoteSet:     o.NoteSet,
	}

	u.Say("Share an app or folder on your pen (Enter cancels unless a [default] is shown).\n")

	// 1. Resolve pen (if joined) or prompt for a one-time server setup link.
	pens := deps.listPens()
	hostedOnly := deps.listHostedOnly(pens)
	var penLabel string
	if len(pens) == 0 {
		u.Say("This computer isn't joined to a pen as a personal device yet. Open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer, or paste a one-time setup link below.")
		if len(hostedOnly) > 0 {
			parts := make([]string, 0, len(hostedOnly))
			for _, h := range hostedOnly {
				parts = append(parts, formatHostedOnlySummary(h))
			}
			u.Say("  Hosted-only pens here: %s — manage shares from your dashboard (https://my.<handle>.<pen> or 'hogman ui').", strings.Join(parts, "; "))
		}
		rawLink, err := promptShareLink(u)
		if err != nil {
			return nil, err
		}
		res.RawLink = rawLink
	} else {
		p, err := ResolvePenConnWithHosted(pens, hostedOnly, o.Pen, u)
		if err != nil {
			return nil, err
		}
		res.Pen = p.Zone
		penLabel = p.Zone
		u.Say("  Pen: %s", p.Zone)
	}

	// 2. Pick a detected local port or enter a folder / port / LAN URL.
	discovered := deps.discoverPorts(HogmanProxyPorts(pens))
	rawTarget, suggestedPortName, folder, err := promptShareTarget(discovered, u)
	if err != nil {
		return nil, err
	}
	res.Target = rawTarget

	// 3. Pick site name or private random name.
	if !res.PrivateName {
		suggestion := suggestShareName(rawTarget, folder, suggestedPortName)
		name, privateName, err := promptShareName(penLabel, suggestion, u)
		if err != nil {
			return nil, err
		}
		res.Name = name
		res.PrivateName = privateName
	}

	// 4. Optional description shown on the pen's home page.
	if !res.NoteSet {
		note, err := promptShareNote(res.PrivateName, u)
		if err != nil {
			return nil, err
		}
		if note != "" {
			res.Note = note
			res.NoteSet = true
		}
	}

	return res, nil
}

func promptShareLink(u *ui.UI) (string, error) {
	for {
		raw := strings.TrimSpace(u.Ask("  Paste your one-time setup link (Enter to cancel): "))
		if raw == "" {
			return "", clierr.Errorf("cancelled")
		}
		parsed, err := link.Parse(raw)
		if err != nil {
			u.Note("%v", err)
			continue
		}
		isShareCred := (parsed.DeviceKey != "" && parsed.ForShare) || (parsed.InviteToken != "" && (parsed.ForShare || (parsed.CodeHint == "" && parsed.ShortCode != "")))
		if !isShareCred {
			u.Note("that looks like a personal join/invite link — use a one-time setup code from your dashboard (https://my.<handle>.<pen> or 'hogman ui' → Connected computers → + Connect a computer)")
			continue
		}
		return raw, nil
	}
}

func promptShareTarget(discovered []DiscoveredPort, u *ui.UI) (rawTarget, suggestedName string, folder bool, err error) {
	if len(discovered) > 0 {
		u.Say("\nWhat do you want to share?")
		for i, p := range discovered {
			u.Say("  %d) %s", i+1, formatDiscoveredPort(p))
		}
		otherIdx := len(discovered) + 1
		u.Say("  %d) A folder, another port, or a LAN URL (e.g. ~/Photos, 8080, http://192.168.1.40)", otherIdx)

		for {
			ans := strings.TrimSpace(u.Ask(fmt.Sprintf("  Choose [1-%d] or type a target directly (Enter to cancel): ", otherIdx)))
			if ans == "" {
				return "", "", false, clierr.Errorf("cancelled")
			}
			if idx, err := strconv.Atoi(ans); err == nil && idx >= 1 && idx <= otherIdx {
				if idx <= len(discovered) {
					picked := discovered[idx-1]
					return picked.Target(), picked.SuggestedName, false, nil
				}
				// User explicitly chose "other" -> ask for the custom target below.
				break
			}
			// Allow direct port/URL/folder entry right at the menu prompt too.
			if _, isFolder, perr := ParseTarget(ans); perr == nil {
				return ans, "", isFolder, nil
			} else {
				u.Note("%v", perr)
			}
		}
	}

	for {
		ans := strings.TrimSpace(u.Ask("  What to share (port like 8080, LAN URL, or folder like ~/Photos): "))
		if ans == "" {
			return "", "", false, clierr.Errorf("cancelled")
		}
		if _, isFolder, perr := ParseTarget(ans); perr == nil {
			return ans, "", isFolder, nil
		} else {
			u.Note("%v", perr)
		}
	}
}

func promptShareName(penZone, suggestion string, u *ui.UI) (name string, privateName bool, err error) {
	if penZone != "" {
		u.Say("\nSite name under .%s (visible in public certificate logs; contents stay private).", penZone)
	} else {
		u.Say("\nSite name on your pen (visible in public certificate logs; contents stay private).")
	}
	u.Say("  Type \"private\" to use a random address instead.")

	prompt := "  Site name (e.g. photos, or \"private\"): "
	if suggestion != "" {
		prompt = fmt.Sprintf("  Site name [%s] (or \"private\"): ", suggestion)
	}
	for {
		ans := strings.ToLower(strings.TrimSpace(u.Ask(prompt)))
		if ans == "" {
			if suggestion != "" {
				ans = suggestion
			} else {
				return "", false, clierr.Errorf("cancelled")
			}
		}
		if ans == "private" {
			return "", true, nil
		}
		if !NameRE.MatchString(ans) || ans == "list" || ans == "stop" {
			u.Note("%q can't be a name: use lowercase letters, digits, and dashes (like blog or my-notes)", ans)
			continue
		}
		if IsReservedName(ans) {
			u.Note("%q is reserved by the network and can't be used as a share name", ans)
			continue
		}
		return ans, false, nil
	}
}

func promptShareNote(privateName bool, u *ui.UI) (string, error) {
	prompt := "  Short description for the home page (optional, Enter to skip): "
	if privateName {
		prompt = "  Label shown on the home page (recommended for private names, Enter to skip): "
	}
	for {
		raw := strings.TrimSpace(u.Ask(prompt))
		if raw == "" {
			return "", nil
		}
		collapsed := strings.Join(strings.Fields(raw), " ")
		if len([]rune(collapsed)) > maxWizardNoteRunes {
			u.Note("description must be %d characters or fewer (got %d)", maxWizardNoteRunes, len([]rune(collapsed)))
			continue
		}
		return collapsed, nil
	}
}

// suggestShareName derives a clean default share name from a discovered port or
// folder basename without ever silently truncating long names.
func suggestShareName(rawTarget string, folder bool, suggestedPortName string) string {
	if suggestedPortName != "" && NameRE.MatchString(suggestedPortName) && !IsReservedName(suggestedPortName) {
		return suggestedPortName
	}
	if !folder {
		return ""
	}
	expanded, err := ExpandHomePath(rawTarget)
	if err != nil {
		return ""
	}
	base := strings.ToLower(filepath.Base(filepath.Clean(expanded)))
	var b strings.Builder
	prevDash := false
	for _, r := range base {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		default:
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	clean := strings.Trim(b.String(), "-")
	if clean == "" || len(clean) > 63 || clean == "list" || clean == "stop" || !NameRE.MatchString(clean) || IsReservedName(clean) {
		return ""
	}
	return clean
}
