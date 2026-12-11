package api

import (
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// ------------------------------------------------------------------ views --

type DirectoryEntry struct {
	Name      string `json:"name"`
	ShortName string `json:"short_name,omitempty"`
	Member    string `json:"member"`
	Note      string `json:"note"`
	Private   bool   `json:"private,omitempty"`
	// Unlisted hides the name from other members in GET /api/directory (UX clutter reduction only — not secret, since per-hostname ACME certs appear in public CT logs, and never access control).
	Unlisted       bool   `json:"unlisted,omitempty"`
	PenOnly        bool   `json:"pen_only,omitempty"`
	Online         *bool  `json:"online,omitempty"`
	LastSeen       string `json:"last_seen,omitempty"`
	CanManage      bool   `json:"can_manage,omitempty"`
	RemoveDeviceID *int64 `json:"remove_device_id,omitempty"`
}

type DeviceView struct {
	*store.Device
	Online   *bool  `json:"online,omitempty"`
	LastSeen string `json:"last_seen,omitempty"`
}

func normalizeLastSeen(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || t.IsZero() || t.Unix() <= 0 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func nodePresence(byID map[string]headscale.Node, hsNodeID string) (*bool, string) {
	if hsNodeID == "" || len(byID) == 0 {
		return nil, ""
	}
	n, ok := byID[hsNodeID]
	if !ok {
		return nil, ""
	}
	online := n.Online
	return &online, normalizeLastSeen(n.LastSeen)
}

type InviteView struct {
	*store.Invite
	State string `json:"state"`
}

func inviteViews(in []*store.Invite) []InviteView {
	out := make([]InviteView, 0, len(in))
	for _, i := range in {
		out = append(out, InviteView{i, i.State()})
	}
	return out
}
