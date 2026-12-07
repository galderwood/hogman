package share

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func ListState(running, managed bool) string {
	switch {
	case running && managed:
		return "running in the background, starts at login"
	case running:
		return "running in the background"
	case managed:
		return "stopped (starts at login)"
	default:
		return "not running"
	}
}

type ListItem struct {
	Name    string `json:"name"`
	Zone    string `json:"zone"`
	URL     string `json:"url"`
	Target  string `json:"target"`
	Folder  bool   `json:"folder"`
	Note    string `json:"note,omitempty"`
	Private bool   `json:"private,omitempty"`
	Running bool   `json:"running"`
	Managed bool   `json:"managed"`
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
}

func CollectListItems(dirs []string) []ListItem {
	items := make([]ListItem, 0, len(dirs))
	for _, d := range dirs {
		c, err := state.LoadShare(d)
		if err != nil {
			continue
		}
		running := PID(d) != 0
		managed := platform.ShareServiceConfigured(c)
		stateLabel := ListState(running, managed)
		errMsg := ""
		if !running {
			if st := state.ReadShareStatus(d); st.State == "error" && st.Error != "" {
				errMsg = link.SingleLine(st.Error)
				stateLabel += ": " + errMsg
			}
		}
		items = append(items, ListItem{
			Name:    c.Name,
			Zone:    c.Zone,
			URL:     c.URL(),
			Target:  c.Target,
			Folder:  c.Folder,
			Note:    c.Note,
			Private: c.PrivateName,
			Running: running,
			Managed: managed,
			State:   stateLabel,
			Error:   errMsg,
		})
	}
	return items
}

func FormatListTable(w io.Writer, items []ListItem) {
	hasNote := false
	for _, item := range items {
		if item.Note != "" {
			hasNote = true
			break
		}
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if hasNote {
		fmt.Fprintln(tw, "NAME\tPEN\tURL\tTARGET\tNOTE\tSTATUS")
	} else {
		fmt.Fprintln(tw, "NAME\tPEN\tURL\tTARGET\tSTATUS")
	}
	for _, item := range items {
		pen := link.ShortPenLabel(item.Zone)
		if hasNote {
			noteCol := item.Note
			if noteCol == "" {
				noteCol = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", item.Name, pen, item.URL, item.Target, noteCol, item.State)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", item.Name, pen, item.URL, item.Target, item.State)
		}
	}
	_ = tw.Flush()
}

func List(zone string, asJSON bool, u *ui.UI) error {
	all := state.AllShares("")
	resolvedZone, err := ResolveZoneFilter(all, zone, u)
	if err != nil {
		return err
	}
	dirs := state.AllShares(resolvedZone)
	if asJSON {
		return u.WriteJSON(CollectListItems(dirs))
	}
	if len(dirs) == 0 {
		if resolvedZone != "" {
			u.Say("This computer shares nothing on %s.", resolvedZone)
		} else {
			u.Say("This computer shares nothing. Start with: hogman share <name> <target>")
		}
		return nil
	}
	FormatListTable(u.OutWriter(), CollectListItems(dirs))
	return nil
}

func NormalizeLookup(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}

func MatchesLookup(shareName, shareZone, query string) bool {
	if query == "" {
		return false
	}
	sn := strings.ToLower(shareName)
	sz := strings.ToLower(shareZone)
	if query == sn || query == sn+"."+sz {
		return true
	}
	if pen := link.ShortPenLabel(sz); pen != "" && query == sn+"."+pen {
		return true
	}
	return false
}

func FormatActiveSharesHint(dirs []string) string {
	if len(dirs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n  Active shares on this computer:")
	for _, d := range dirs {
		name := filepath.Base(d)
		zone := filepath.Base(filepath.Dir(d))
		fmt.Fprintf(&sb, "\n    hogman share stop %s   (%s)", name, link.ShortPenLabel(zone))
	}
	return sb.String()
}
