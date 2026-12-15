package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

var cliSiteShortNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,3}$`)

func validateSiteArg(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if s == "" || strings.ContainsAny(s, " \t\r\n/:@*?\\#") || strings.Contains(s, "..") || net.ParseIP(s) != nil {
		return "", usageErrorf("invalid site name %q", redactSecretArg(raw))
	}
	for _, lbl := range strings.Split(s, ".") {
		if lbl == "" || strings.HasPrefix(lbl, "xn--") || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return "", usageErrorf("invalid site name %q", redactSecretArg(raw))
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", usageErrorf("invalid site name %q", redactSecretArg(raw))
			}
		}
	}
	return s, nil
}

func normalizeSiteShortNameForPen(rawSite, zone string) (string, error) {
	s, err := validateSiteArg(rawSite)
	if err != nil {
		return "", err
	}
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if normZone != "" {
		if s == normZone {
			return "", usageErrorf("invalid site name %q: expected a site under %s, not the bare pen zone", redactSecretArg(rawSite), normZone)
		}
		if strings.HasSuffix(s, "."+normZone) {
			s = strings.TrimSuffix(s, "."+normZone)
		} else if strings.Count(s, ".") >= 2 {
			return "", usageErrorf("site %q does not belong to pen %s", redactSecretArg(rawSite), normZone)
		}
	}
	if !cliSiteShortNameRE.MatchString(s) {
		return "", usageErrorf("invalid site short name %q", redactSecretArg(rawSite))
	}
	return s, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

func parseNodeKeyQueryHex(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "nodekey:")
	if !isHex64(s) {
		return "", false
	}
	return s, true
}

func findConsoleShortNameForNodeKey(ov *agent.DashboardOverviewDTO, nodePubHex string) string {
	if ov == nil {
		return ""
	}
	want := canonicalNodeKeyHex("", nodePubHex)
	if want == "" {
		return ""
	}
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ov.Pen.Zone), "."))
	stripZone := func(fqdn string) string {
		f := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
		if normZone != "" && strings.HasSuffix(f, "."+normZone) {
			return strings.TrimSuffix(f, "."+normZone)
		}
		return ""
	}
	for _, m := range ov.Machines {
		if m.SharesOnly {
			continue
		}
		if canonicalNodeKeyHex(m.NodeKey, m.NodePubKeyHex) != want {
			continue
		}
		if s := strings.TrimSpace(m.ShortName); s != "" {
			return s
		}
		if s := stripZone(m.ConsoleFQDN); s != "" {
			return s
		}
	}
	for _, p := range ov.PendingApprovals {
		if canonicalNodeKeyHex(p.NodeKey, p.NodePubKeyHex) != want {
			continue
		}
		if s := strings.TrimSpace(p.ConsoleShortName); s != "" {
			return s
		}
		if s := stripZone(p.ConsoleFQDN); s != "" {
			return s
		}
	}
	return ""
}

func isRPCNotFound(err error) bool {
	var rpcErr *agent.PenLockRPCError
	if !errors.As(err, &rpcErr) || rpcErr.Status != http.StatusNotFound {
		return false
	}
	msg := strings.TrimSpace(rpcErr.Msg)
	if msg == "" || strings.EqualFold(msg, "not found") || strings.Contains(strings.ToLower(msg), "404 page not found") {
		return false
	}
	return true
}

// ------------------------------------------------------ JSON output shapes --

type cliAddDeviceOutputJSON struct {
	OK         bool   `json:"ok"`
	Pen        string `json:"pen"`
	Token      string `json:"token,omitempty"`
	ShortJoin  string `json:"short_join,omitempty"`
	JoinLink   string `json:"join_link,omitempty"`
	Code       string `json:"code,omitempty"`
	ValidUntil string `json:"valid_until,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}

type cliRejectDeviceOutputJSON struct {
	OK       bool   `json:"ok"`
	Pen      string `json:"pen"`
	DeviceID int64  `json:"device_id,omitempty"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Owner    string `json:"owner,omitempty"`
	NodeKey  string `json:"node_key"`
	Removed  bool   `json:"removed"`
}

type cliRemoveDeviceOutputJSON struct {
	OK       bool   `json:"ok"`
	Pen      string `json:"pen"`
	DeviceID int64  `json:"device_id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Owner    string `json:"owner,omitempty"`
}

type cliSiteItemJSON struct {
	Name              string `json:"name"`
	FQDN              string `json:"fqdn"`
	URL               string `json:"url"`
	RunBy             string `json:"run_by"`
	SubPen            string `json:"subpen,omitempty"`
	SubPenName        string `json:"subpen_name,omitempty"`
	Online            bool   `json:"online"`
	Status            string `json:"status"`
	Approval          string `json:"approval"`
	Private           bool   `json:"private,omitempty"`
	PenOnly           bool   `json:"pen_only,omitempty"`
	Note              string `json:"note,omitempty"`
	CanManage         bool   `json:"can_manage,omitempty"`
	NeedsSiteApproval bool   `json:"needs_site_approval,omitempty"`
}

type cliSitesOutputJSON struct {
	Pen            string            `json:"pen"`
	SubPen         string            `json:"subpen,omitempty"`
	Me             cliPenViewMeJSON  `json:"me"`
	PenLockEnabled bool              `json:"pen_lock_enabled"`
	Sites          []cliSiteItemJSON `json:"sites"`
}

type cliSiteNoteOutputJSON struct {
	OK        bool   `json:"ok"`
	Pen       string `json:"pen"`
	ShortName string `json:"short_name"`
	Note      string `json:"note"`
}

type cliSiteRemoveOutputJSON struct {
	OK              bool     `json:"ok"`
	Pen             string   `json:"pen"`
	ShortName       string   `json:"short_name"`
	FQDN            string   `json:"fqdn"`
	UnsharedPenLock bool     `json:"unshared_penlock"`
	SiteSeq         uint64   `json:"site_seq,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

type cliActivityOutputJSON struct {
	Pen     string                         `json:"pen"`
	Total   int                            `json:"total"`
	Entries []agent.DashboardAuditEntryDTO `json:"entries"`
}

type cliPenActionURLOutputJSON struct {
	OK        bool   `json:"ok"`
	Pen       string `json:"pen"`
	ShortName string `json:"short_name,omitempty"`
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// --------------------------------------------------------- devices actions --

func (r *penViewRunner) runDevicesAdd(ctx context.Context, pen string, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Creating personal device code")
	}
	zone, resp, err := r.svc.AddDevice(ctx, qPen)
	sp.Stop()
	if err != nil {
		return wrapPenViewError(err)
	}
	if resp == nil {
		return errorf("add-device returned empty response")
	}
	token := strings.TrimSpace(resp.Token)
	shortJoin := strings.TrimSpace(resp.ShortJoin)
	joinLink := strings.TrimSpace(resp.JoinLink)
	if token != "" && hasURLScheme(token) {
		return errorf("refusing device code output: locked-pen device tokens must never be URLs")
	}
	primary := token
	if primary == "" {
		primary = shortJoin
	}
	if primary == "" {
		primary = joinLink
	}
	if primary == "" {
		return errorf("add-device returned an empty join code")
	}

	if asJSON {
		return r.ui.WriteJSON(cliAddDeviceOutputJSON{
			OK:         true,
			Pen:        zone,
			Token:      token,
			ShortJoin:  shortJoin,
			JoinLink:   joinLink,
			Code:       strings.TrimSpace(resp.Code),
			ValidUntil: strings.TrimSpace(resp.ValidUntil),
			ExpiresAt:  resp.ExpiresAt,
		})
	}

	r.ui.Say("One-time personal device code for %s", orDash(zone))
	if resp.ValidUntil != "" {
		r.ui.Say("Expires: %s", resp.ValidUntil)
	} else if resp.ExpiresAt > 0 {
		r.ui.Say("Expires: %s", time.Unix(resp.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}
	r.ui.Say("\nDevice code (copy this entire line):")
	r.ui.Say("%s\n", primary)
	r.ui.Say("⚠ Treat this one-time code like a password — anyone with it can join a personal device as your account until it expires.")
	r.ui.Say("Next — on your other device, run:")
	if token == "" && shortJoin == "" && joinLink != "" {
		r.ui.Say("  %s join '%s'", cliBinaryName(), primary)
	} else {
		r.ui.Say("  %s join %s", cliBinaryName(), primary)
	}
	r.ui.Say("Or run '%s join' with no arguments and paste this code when asked (input stays hidden).", cliBinaryName())
	return nil
}

func (r *penViewRunner) runDevicesReject(ctx context.Context, pen, rawTarget string, yes, asJSON bool) error {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return usageErrorf("usage: %s devices reject <device-or-nodekey> [--pen <pen>] [--yes] [--json]", cliBinaryName())
	}
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Checking pending devices")
	if err != nil {
		return err
	}
	qPen, _ := resolvePenViewQuery(pen)

	targetHex, isHex := parseNodeKeyQueryHex(target)
	targetID, isID := int64(0), false
	if parsed, perr := strconv.ParseInt(target, 10, 64); perr == nil && parsed > 0 {
		targetID, isID = parsed, true
	}

	var matches []agent.DashboardPendingApprovalDTO
	for _, p := range ov.PendingApprovals {
		pubHex := canonicalNodeKeyHex(p.NodeKey, p.NodePubKeyHex)
		switch {
		case isHex && pubHex == targetHex:
			matches = append(matches, p)
		case isID && p.DeviceID == targetID:
			matches = append(matches, p)
		case !isHex && strings.EqualFold(strings.TrimSpace(p.DeviceName), target):
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		return errorf("no pending device matching %q found on %s", redactSecretArg(target), orDash(ov.Pen.Zone))
	}
	if len(matches) > 1 {
		var desc []string
		for _, m := range matches {
			nk := m.NodeKey
			if nk == "" {
				nk = "nodekey:" + m.NodePubKeyHex
			}
			desc = append(desc, fmt.Sprintf("%s (%s)", orDash(m.DeviceName), nk))
		}
		return errorf("%q matches multiple pending devices on %s (%s); pass the full node key", redactSecretArg(target), orDash(ov.Pen.Zone), strings.Join(desc, ", "))
	}

	cand := matches[0]
	pubHex := canonicalNodeKeyHex(cand.NodeKey, cand.NodePubKeyHex)
	if !isHex64(pubHex) {
		return errorf("cannot reject pending device %q: missing valid 64-hex node key", redactSecretArg(target))
	}
	name := orDash(strings.TrimSpace(cand.DeviceName))
	kind := strings.TrimSpace(cand.Kind)
	if kind == "" {
		kind = penlock.KindPersonal
	}
	owner := strings.TrimSpace(cand.Handle)

	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("rejecting pending device %q requires interactive confirmation on a terminal or --yes", name)
		}
		prompt := fmt.Sprintf("Reject and remove pending %s %q (owner: %s) on %s?", kind, name, orDash(owner), orDash(ov.Pen.Zone))
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: pending device rejection cancelled")
		}
	}

	zone, resp, err := r.svc.RejectNode(ctx, qPen, agent.DashboardRejectNodeReq{
		NodePubKeyHex: pubHex,
		DeviceID:      cand.DeviceID,
	})
	if err != nil {
		return wrapPenViewError(err)
	}
	if zone == "" {
		zone = ov.Pen.Zone
	}
	devID := cand.DeviceID
	if resp != nil && resp.DeviceID > 0 {
		devID = resp.DeviceID
	}
	nodeKey := strings.TrimSpace(cand.NodeKey)
	if nodeKey == "" {
		nodeKey = "nodekey:" + pubHex
	}

	if asJSON {
		return r.ui.WriteJSON(cliRejectDeviceOutputJSON{
			OK:       true,
			Pen:      zone,
			DeviceID: devID,
			Name:     name,
			Kind:     kind,
			Owner:    owner,
			NodeKey:  nodeKey,
			Removed:  resp == nil || resp.Removed,
		})
	}

	r.ui.Say("✓ Rejected pending %s %s (id: %s, pen: %s)", kind, name, formatDeviceID(devID), orDash(zone))
	return nil
}

type removableDeviceCandidate struct {
	ID           int64
	Name         string
	DeviceName   string
	ShortName    string
	ConsoleFQDN  string
	Kind         string
	Owner        string
	NodePubHex   string
	IsThisDevice bool
}

func (r *penViewRunner) runDevicesRemove(ctx context.Context, pen, rawTarget string, yes, asJSON bool) error {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return usageErrorf("usage: %s devices remove <id-or-name-or-nodekey> [--pen <pen>] [--yes] [--json]", cliBinaryName())
	}
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading pen devices")
	if err != nil {
		return err
	}
	qPen, _ := resolvePenViewQuery(pen)

	seenID := make(map[int64]bool)
	seenKey := make(map[string]bool)
	var candidates []removableDeviceCandidate
	addCand := func(c removableDeviceCandidate) {
		if (c.ID > 0 && seenID[c.ID]) || (c.NodePubHex != "" && seenKey[c.NodePubHex]) {
			return
		}
		if c.ID > 0 {
			seenID[c.ID] = true
		}
		if c.NodePubHex != "" {
			seenKey[c.NodePubHex] = true
		}
		candidates = append(candidates, c)
	}

	for _, d := range ov.Devices {
		kind := strings.TrimSpace(d.Kind)
		if kind == "" {
			kind = penlock.KindPersonal
		}
		addCand(removableDeviceCandidate{
			ID:           d.ID,
			Name:         strings.TrimSpace(d.Name),
			DeviceName:   strings.TrimSpace(d.Name),
			Kind:         kind,
			Owner:        strings.TrimSpace(d.Member),
			NodePubHex:   canonicalNodeKeyHex(d.NodeKey, ""),
			IsThisDevice: d.IsThisDevice,
		})
	}
	for _, m := range ov.Machines {
		var devID int64
		if m.RemoveDeviceID != nil && *m.RemoveDeviceID > 0 {
			devID = *m.RemoveDeviceID
		}
		name := strings.TrimSpace(m.DisplayName)
		if name == "" {
			name = strings.TrimSpace(m.DeviceName)
		}
		if name == "" {
			name = strings.TrimSpace(m.ShortName)
		}
		addCand(removableDeviceCandidate{
			ID:          devID,
			Name:        name,
			DeviceName:  strings.TrimSpace(m.DeviceName),
			ShortName:   strings.TrimSpace(m.ShortName),
			ConsoleFQDN: strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m.ConsoleFQDN), ".")),
			Kind:        penlock.KindServer,
			Owner:       strings.TrimSpace(m.Member),
			NodePubHex:  canonicalNodeKeyHex(m.NodeKey, m.NodePubKeyHex),
		})
	}

	targetHex, isHex := parseNodeKeyQueryHex(target)
	targetID, isID := int64(0), false
	if parsed, perr := strconv.ParseInt(target, 10, 64); perr == nil && parsed > 0 {
		targetID, isID = parsed, true
	}
	targetNorm := strings.ToLower(strings.TrimSuffix(target, "."))

	var matches []removableDeviceCandidate
	for _, c := range candidates {
		switch {
		case isID && c.ID == targetID:
			matches = append(matches, c)
		case isHex && c.NodePubHex == targetHex:
			matches = append(matches, c)
		case !isHex && (strings.EqualFold(c.Name, target) ||
			(c.DeviceName != "" && strings.EqualFold(c.DeviceName, target)) ||
			(c.ShortName != "" && strings.EqualFold(c.ShortName, target)) ||
			(c.ConsoleFQDN != "" && c.ConsoleFQDN == targetNorm)):
			matches = append(matches, c)
		}
	}

	if len(matches) == 0 {
		// Helpful error if target matches a pending approval instead.
		for _, p := range ov.PendingApprovals {
			pubHex := canonicalNodeKeyHex(p.NodeKey, p.NodePubKeyHex)
			if (isHex && pubHex == targetHex) || (isID && p.DeviceID == targetID) || strings.EqualFold(strings.TrimSpace(p.DeviceName), target) {
				shortPen := shortPenArg(ov.Pen)
				safeTarget := redactSecretArg(target)
				return errorf("%q is still pending approval on %s; run '%s devices reject --pen %s %s' instead",
					safeTarget, orDash(ov.Pen.Zone), cliBinaryName(), shortPen, safeTarget)
			}
		}
		return errorf("no approved device or server matching %q found on %s", redactSecretArg(target), orDash(ov.Pen.Zone))
	}
	if len(matches) > 1 {
		var desc []string
		for _, m := range matches {
			desc = append(desc, fmt.Sprintf("%s (id=%s, owner=%s)", orDash(m.Name), formatDeviceID(m.ID), orDash(m.Owner)))
		}
		return errorf("%q matches multiple devices on %s (%s); pass the numeric device ID or node key",
			redactSecretArg(target), orDash(ov.Pen.Zone), strings.Join(desc, ", "))
	}

	cand := matches[0]
	if cand.ID <= 0 {
		return errorf("cannot remove %q on %s: device has no removable ID", orDash(cand.Name), orDash(ov.Pen.Zone))
	}
	displayName := orDash(cand.Name)

	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("removing %s %q (id: %d) requires interactive confirmation on a terminal or --yes", cand.Kind, displayName, cand.ID)
		}
		suffix := ""
		if cand.IsThisDevice {
			suffix = " (this device)"
		}
		prompt := fmt.Sprintf("Remove %s %q%s (id: %d, owner: %s) from %s?",
			cand.Kind, displayName, suffix, cand.ID, orDash(cand.Owner), orDash(ov.Pen.Zone))
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: device removal cancelled")
		}
	}

	zone, _, err := r.svc.RemoveDevice(ctx, qPen, cand.ID)
	if err != nil {
		return wrapPenViewError(err)
	}
	if zone == "" {
		zone = ov.Pen.Zone
	}

	if asJSON {
		return r.ui.WriteJSON(cliRemoveDeviceOutputJSON{
			OK:       true,
			Pen:      zone,
			DeviceID: cand.ID,
			Name:     displayName,
			Kind:     cand.Kind,
			Owner:    cand.Owner,
		})
	}

	r.ui.Say("✓ Removed %s %s (id: %d, pen: %s)", cand.Kind, displayName, cand.ID, orDash(zone))
	return nil
}

// ------------------------------------------------------------ sites actions --

func (r *penViewRunner) runSites(ctx context.Context, pen, rawSubPen string, asJSON bool) error {
	subPenFilter := ""
	if strings.TrimSpace(rawSubPen) != "" {
		slug, err := normalizeSubPenSlugArg(rawSubPen)
		if err != nil {
			return err
		}
		subPenFilter = slug
	}
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading shared sites")
	if err != nil {
		return err
	}

	me := meViewFromDTO(ov.Me)
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ov.Pen.Zone), "."))
	sites := make([]cliSiteItemJSON, 0, len(ov.Sites))
	hasSubPenSites := false
	for _, s := range ov.Sites {
		siteSubPen := strings.ToLower(strings.TrimSpace(s.SubPen))
		if subPenFilter != "" && siteSubPen != subPenFilter {
			continue
		}
		if siteSubPen != "" {
			hasSubPenSites = true
		}
		fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.FQDN), "."))
		name := strings.TrimSpace(s.ShortName)
		if name == "" && fqdn != "" && normZone != "" {
			name = strings.TrimSuffix(fqdn, "."+normZone)
		}
		if name == "" {
			name = fqdn
		}
		urlStr := ""
		if fqdn != "" {
			urlStr = "https://" + fqdn + "/"
		}
		status := formatOnlineStatus(s.Online)
		if s.NeedsSiteApproval {
			status = "pending"
		}
		approval := formatApprovalLabel(ov.Pen.PenLockEnabled, s.PenLockVerified && !s.NeedsSiteApproval)
		sites = append(sites, cliSiteItemJSON{
			Name:              orDash(name),
			FQDN:              fqdn,
			URL:               urlStr,
			RunBy:             strings.TrimSpace(s.Member),
			SubPen:            siteSubPen,
			SubPenName:        strings.TrimSpace(s.SubPenName),
			Online:            s.Online,
			Status:            status,
			Approval:          approval,
			Private:           s.Private,
			PenOnly:           s.PenOnly,
			Note:              strings.TrimSpace(s.Note),
			CanManage:         s.CanManage,
			NeedsSiteApproval: s.NeedsSiteApproval,
		})
	}
	slices.SortFunc(sites, func(a, b cliSiteItemJSON) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.FQDN, b.FQDN)
	})

	out := cliSitesOutputJSON{
		Pen:            ov.Pen.Zone,
		SubPen:         subPenFilter,
		Me:             me,
		PenLockEnabled: ov.Pen.PenLockEnabled,
		Sites:          sites,
	}
	if asJSON {
		return r.ui.WriteJSON(out)
	}

	if subPenFilter != "" {
		r.ui.Say("Pen: %s / sub-pen: %s (Pen Lock: %s)", orDash(out.Pen), subPenFilter, penLockEnabledLabel(out.PenLockEnabled))
	} else {
		r.ui.Say("Pen: %s (Pen Lock: %s)", orDash(out.Pen), penLockEnabledLabel(out.PenLockEnabled))
	}
	if len(out.Sites) == 0 {
		r.ui.Say("")
		if subPenFilter != "" {
			r.ui.Say("No shared sites in sub-pen %s on %s.", subPenFilter, orDash(out.Pen))
		} else {
			r.ui.Say("No shared sites on %s.", orDash(out.Pen))
		}
		return nil
	}

	r.ui.Say("")
	rows := make([][]string, 0, len(out.Sites))
	if hasSubPenSites {
		for _, s := range out.Sites {
			rows = append(rows, []string{
				s.Name,
				orDash(s.URL),
				orDash(s.SubPen),
				orDash(s.RunBy),
				s.Status,
				orDash(s.Note),
			})
		}
		renderAlignedTable(r.ui, "", []string{"NAME", "URL", "SUB-PEN", "RUN BY", "STATUS", "NOTE"}, rows)
	} else {
		for _, s := range out.Sites {
			rows = append(rows, []string{
				s.Name,
				orDash(s.URL),
				orDash(s.RunBy),
				s.Status,
				orDash(s.Note),
			})
		}
		renderAlignedTable(r.ui, "", []string{"NAME", "URL", "RUN BY", "STATUS", "NOTE"}, rows)
	}
	return nil
}

func (r *penViewRunner) runSitesNote(ctx context.Context, pen, rawSite, rawNote string, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	if _, err := validateSiteArg(rawSite); err != nil {
		return err
	}
	note := strings.TrimSpace(rawNote)

	zone, resp, err := r.svc.RenameSite(ctx, qPen, rawSite, note)
	if err != nil {
		return wrapPenViewError(err)
	}
	shortName := strings.TrimSpace(rawSite)
	finalNote := note
	if resp != nil {
		if resp.ShortName != "" {
			shortName = resp.ShortName
		}
		finalNote = resp.Note
	}

	if asJSON {
		return r.ui.WriteJSON(cliSiteNoteOutputJSON{
			OK:        true,
			Pen:       zone,
			ShortName: shortName,
			Note:      finalNote,
		})
	}

	if finalNote == "" {
		r.ui.Say("✓ Cleared note for %s (pen: %s)", shortName, orDash(zone))
	} else {
		r.ui.Say("✓ Updated note for %s (pen: %s): %s", shortName, orDash(zone), finalNote)
	}
	return nil
}

func (r *penViewRunner) runSitesRemove(ctx context.Context, pen, rawSite string, yes, asJSON bool, lockSvc lockService) error {
	if _, err := validateSiteArg(rawSite); err != nil {
		return err
	}
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading pen sites")
	if err != nil {
		return err
	}
	qPen, _ := resolvePenViewQuery(pen)

	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ov.Pen.Zone), "."))
	shortName, serr := normalizeSiteShortNameForPen(rawSite, normZone)
	if serr != nil {
		return serr
	}
	fqdn := shortName
	if normZone != "" {
		fqdn = shortName + "." + normZone
	}

	var removeDevID *int64
	for _, s := range ov.Sites {
		sFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.FQDN), "."))
		if sFQDN == fqdn {
			removeDevID = s.RemoveDeviceID
			break
		}
	}

	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("removing site %q requires interactive confirmation on a terminal or --yes", fqdn)
		}
		prompt := fmt.Sprintf("Remove site %s from %s?", fqdn, orDash(ov.Pen.Zone))
		if ov.Pen.PenLockEnabled {
			prompt = fmt.Sprintf("Remove site %s from %s and publish a Pen Lock unshare tombstone?", fqdn, orDash(ov.Pen.Zone))
		}
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: site removal cancelled")
		}
	}

	zone, resp, err := r.svc.RemoveSite(ctx, qPen, agent.DashboardRemoveSiteReq{
		ShortName:      shortName,
		FQDN:           fqdn,
		RemoveDeviceID: removeDevID,
	})
	if err != nil && isRPCNotFound(err) && ov.Pen.PenLockEnabled && lockSvc != nil && fqdn != "" {
		// Site is already absent from the pen directory; publish a Pen Lock
		// unshare tombstone (node_pubkey = ∅) so older attestations cannot replay.
		unRes, uerr := lockSvc.UnshareSite(ctx, qPen, fqdn)
		if uerr != nil {
			return wrapPenViewError(uerr)
		}
		if unRes == nil {
			return errorf("site unshare returned empty result")
		}
		outZone := unRes.PenZone
		if outZone == "" {
			outZone = ov.Pen.Zone
		}
		outFQDN := unRes.FQDN
		if outFQDN == "" {
			outFQDN = fqdn
		}
		if asJSON {
			return r.ui.WriteJSON(cliSiteRemoveOutputJSON{
				OK:              true,
				Pen:             outZone,
				ShortName:       shortName,
				FQDN:            outFQDN,
				UnsharedPenLock: true,
				SiteSeq:         unRes.SiteSeq,
			})
		}
		r.ui.Say("✓ Unshared site %s in Pen Lock (pen: %s; already absent from directory)", outFQDN, orDash(outZone))
		r.ui.Say("  Tombstone:        node_pubkey = ∅")
		r.ui.Say("  Site seq:         %d", unRes.SiteSeq)
		if unRes.TKAHead != "" {
			r.ui.Say("  TKA head:         %s", unRes.TKAHead)
		}
		return nil
	}
	if err != nil {
		return wrapPenViewError(err)
	}
	if zone == "" {
		zone = ov.Pen.Zone
	}
	unshared := false
	var warnings []string
	if resp != nil {
		unshared = resp.UnsharedPenLock
		warnings = resp.Warnings
		if resp.FQDN != "" {
			fqdn = resp.FQDN
		}
		if resp.ShortName != "" {
			shortName = resp.ShortName
		}
	}

	if asJSON {
		return r.ui.WriteJSON(cliSiteRemoveOutputJSON{
			OK:              true,
			Pen:             zone,
			ShortName:       shortName,
			FQDN:            fqdn,
			UnsharedPenLock: unshared,
			Warnings:        warnings,
		})
	}

	r.ui.Say("✓ Removed site %s (pen: %s)", orDash(fqdn), orDash(zone))
	if unshared {
		r.ui.Say("  Pen Lock:         unshare tombstone published (node_pubkey = ∅)")
	}
	for _, w := range warnings {
		r.ui.Say("⚠ WARNING: %s", w)
	}
	return nil
}

// --------------------------------------------------------------- activity --

func (r *penViewRunner) runActivity(ctx context.Context, pen string, limit int, asJSON bool) error {
	if limit < 0 {
		return usageErrorf("--limit must be 0 (all) or a positive integer")
	}
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Loading pen activity")
	}
	zone, resp, err := r.svc.Audit(ctx, qPen)
	sp.Stop()
	if err != nil {
		return wrapPenViewError(err)
	}
	entries := make([]agent.DashboardAuditEntryDTO, 0)
	if resp != nil && len(resp.Entries) > 0 {
		entries = append(entries, resp.Entries...)
	}
	total := len(entries)
	if limit > 0 && len(entries) > limit {
		entries = entries[:limit]
	}

	if asJSON {
		return r.ui.WriteJSON(cliActivityOutputJSON{
			Pen:     zone,
			Total:   total,
			Entries: entries,
		})
	}

	r.ui.Say("Pen: %s", orDash(zone))
	if len(entries) == 0 {
		r.ui.Say("")
		r.ui.Say("No activity recorded on %s.", orDash(zone))
		return nil
	}

	hasDetail := false
	for _, e := range entries {
		if strings.TrimSpace(e.Detail) != "" {
			hasDetail = true
			break
		}
	}

	r.ui.Say("")
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		ts := "-"
		if e.At > 0 {
			ts = time.Unix(e.At, 0).UTC().Format(time.RFC3339)
		}
		row := []string{
			ts,
			orDash(e.Actor),
			orDash(e.Action),
			orDash(e.Target),
		}
		if hasDetail {
			row = append(row, orDash(e.Detail))
		}
		rows = append(rows, row)
	}
	headers := []string{"TIME", "ACTOR", "ACTION", "TARGET"}
	if hasDetail {
		headers = append(headers, "DETAIL")
	}
	renderAlignedTable(r.ui, "", headers, rows)
	if limit > 0 && total > limit {
		r.ui.Say("")
		r.ui.Say("Showing %d of %d entries (pass --limit 0 to show all).", len(entries), total)
	}
	return nil
}

// -------------------------------------------------------------------- pen --

func (r *penViewRunner) runPenRenew(ctx context.Context, pen string, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Generating pen renewal link")
	}
	zone, resp, err := r.svc.BillingRenew(ctx, qPen)
	sp.Stop()
	if err != nil {
		return wrapPenViewError(err)
	}
	if resp == nil || strings.TrimSpace(resp.URL) == "" {
		return errorf("renewal request returned an empty checkout URL")
	}

	if asJSON {
		return r.ui.WriteJSON(cliPenActionURLOutputJSON{
			OK:        true,
			Pen:       zone,
			URL:       strings.TrimSpace(resp.URL),
			ExpiresAt: strings.TrimSpace(resp.ExpiresAt),
		})
	}

	r.ui.Say("Renewal link for %s", orDash(zone))
	if resp.ExpiresAt != "" {
		r.ui.Say("Expires: %s", resp.ExpiresAt)
	}
	r.ui.Say("\nOpen this link in your browser to renew your pen:")
	r.ui.Say("  %s", strings.TrimSpace(resp.URL))
	return nil
}

func (r *penViewRunner) runPenDelete(ctx context.Context, pen, confirmFlag string, asJSON bool) error {
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading pen details")
	if err != nil {
		return err
	}
	qPen, _ := resolvePenViewQuery(pen)
	penShort := shortPenArg(ov.Pen)
	if penShort == "" {
		return errorf("cannot delete pen: unable to determine pen short name")
	}

	// Global --yes MUST NEVER bypass exact pen-name confirmation for pen delete.
	confirm := strings.TrimSpace(confirmFlag)
	if confirm != "" {
		if confirm != penShort {
			return errorf("--confirm %q does not match pen short name %q; refusing to delete %s", redactSecretArg(confirm), penShort, orDash(ov.Pen.Zone))
		}
	} else {
		if !r.ui.IsTerminal() {
			return errorf("permanently deleting %s requires interactive exact-name confirmation on a terminal or --confirm %s (--yes is not accepted)",
				orDash(ov.Pen.Zone), penShort)
		}
		warn := fmt.Sprintf("Permanently delete pen %s? All members, devices, sites, and DNS names in this pen will be removed.", orDash(ov.Pen.Zone))
		if pd := ov.Me.PenDelete; pd != nil && (pd.MemberCount > 0 || pd.DeviceCount > 0) {
			warn = fmt.Sprintf("Permanently delete pen %s (%d member(s), %d device(s))? This cannot be undone.",
				orDash(ov.Pen.Zone), pd.MemberCount, pd.DeviceCount)
		}
		if !r.ui.TypedConfirmAction(penShort, warn, "permanently delete "+orDash(ov.Pen.Zone)) {
			return errorf("aborted: pen name did not match, so %s was not deleted", orDash(ov.Pen.Zone))
		}
	}

	zone, resp, err := r.svc.PenDelete(ctx, qPen, penShort)
	if err != nil {
		return wrapPenViewError(err)
	}
	if zone == "" {
		zone = ov.Pen.Zone
	}
	if resp == nil || strings.TrimSpace(resp.URL) == "" {
		return errorf("pen delete returned an empty confirmation URL")
	}

	if asJSON {
		return r.ui.WriteJSON(cliPenActionURLOutputJSON{
			OK:        true,
			Pen:       zone,
			ShortName: penShort,
			URL:       strings.TrimSpace(resp.URL),
			ExpiresAt: strings.TrimSpace(resp.ExpiresAt),
		})
	}

	r.ui.Say("Permanent deletion link for %s", orDash(zone))
	if resp.ExpiresAt != "" {
		r.ui.Say("Expires: %s", resp.ExpiresAt)
	}
	r.ui.Say("\nOpen this link in your browser to finish permanently deleting %s:", orDash(zone))
	r.ui.Say("  %s", strings.TrimSpace(resp.URL))
	return nil
}

// ------------------------------------------------------ Cobra constructors --

func newMembersCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	pv := newPenViewRunner(u, h.penView)
	lr := newLockRunner(u, h.lock)
	var (
		pen    string
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "members",
		Short: "List and manage pen members",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runMembers(cmdContext(cmd), pen, asJSON)
		},
	}
	cmd.PersistentFlags().StringVar(&pen, "pen", "", "which pen to manage (short name or full zone; or set HOGMAN_PEN)")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output as JSON")

	listC := &cobra.Command{
		Use:   "list",
		Short: "List members of a joined pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runMembers(cmdContext(cmd), pen, asJSON)
		},
	}

	var inviteRole string
	inviteC := &cobra.Command{
		Use:   "invite <handle>",
		Short: "Mint a private invite code for a new member or admin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runInvite(cmdContext(cmd), pen, args[0], inviteRole, asJSON)
		},
	}
	inviteC.Flags().StringVar(&inviteRole, "role", penlock.RoleMember, "role for invited member: member or admin (owner is forbidden)")

	var kickReason string
	kickC := &cobra.Command{
		Use:   "kick <handle>",
		Short: "Permanently remove a member and revoke their keys",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runKick(cmdContext(cmd), pen, args[0], kickReason, o.yes, asJSON)
		},
	}
	kickC.Flags().StringVar(&kickReason, "reason", "", "optional reason recorded in the pen activity log (max 256 characters)")

	demoteC := &cobra.Command{
		Use:   "demote <handle>",
		Short: "Demote a member's role and revoke elevated attestations",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runDemote(cmdContext(cmd), pen, args[0], o.yes, asJSON)
		},
	}

	var (
		relinkServerSAS []string
		confirmRelink   bool
		resumeRelink    bool
	)
	relinkC := &cobra.Command{
		Use:   "relink <handle>",
		Short: "Re-link a member who lost their personal devices (zero-outage server handoff)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runRelink(cmdContext(cmd), pen, args[0], relinkServerSAS, confirmRelink, resumeRelink, asJSON)
		},
	}
	relinkC.Flags().StringArrayVar(&relinkServerSAS, "server-sas", nil, "6-digit SAS fingerprint of each surviving server to verify non-interactively (repeatable; --yes cannot bypass)")
	relinkC.Flags().BoolVar(&confirmRelink, "confirm-relink", false, "confirm member re-link non-interactively (surviving servers still require --server-sas)")
	relinkC.Flags().BoolVar(&resumeRelink, "resume", false, "resume interrupted Step 4 old-key revocations without minting a second token")

	cmd.AddCommand(listC, inviteC, kickC, demoteC, relinkC)
	return cmd
}

func newDevicesCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	pv := newPenViewRunner(u, h.penView)
	lr := newLockRunner(u, h.lock)
	var (
		pen    string
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "devices",
		Short: "List and manage personal devices and servers in a pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runDevices(cmdContext(cmd), pen, asJSON)
		},
	}
	cmd.PersistentFlags().StringVar(&pen, "pen", "", "which pen to manage (short name or full zone; or set HOGMAN_PEN)")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output as JSON")

	listC := &cobra.Command{
		Use:   "list",
		Short: "List personal devices and connected servers in a joined pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runDevices(cmdContext(cmd), pen, asJSON)
		},
	}

	addC := &cobra.Command{
		Use:   "add",
		Short: "Create a one-time join code to add another personal device to your account",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runDevicesAdd(cmdContext(cmd), pen, asJSON)
		},
	}

	var (
		approveSAS    string
		approveMember string
		approveName   string
	)
	approveC := &cobra.Command{
		Use:   "approve <device-or-nodekey>",
		Short: "Approve a pending device or server after out-of-band SAS verification",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runApprove(cmdContext(cmd), pen, args[0], approveSAS, approveMember, approveName, asJSON, pv.svc)
		},
	}
	approveC.Flags().StringVar(&approveSAS, "sas", "", "6-digit out-of-band SAS fingerprint shown on the joining device (e.g. 123-456)")
	approveC.Flags().StringVar(&approveMember, "member", "", "expected owning member handle to verify alongside --sas (required non-interactively)")
	approveC.Flags().StringVar(&approveName, "name", "", "optional friendly display name for a server's control panel")

	rejectC := &cobra.Command{
		Use:   "reject <device-or-nodekey>",
		Short: "Reject and delete a pending device awaiting approval",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runDevicesReject(cmdContext(cmd), pen, args[0], o.yes, asJSON)
		},
	}

	removeC := &cobra.Command{
		Use:   "remove <id-or-name-or-nodekey>",
		Short: "Remove an approved personal device or server from the pen",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runDevicesRemove(cmdContext(cmd), pen, args[0], o.yes, asJSON)
		},
	}

	cmd.AddCommand(listC, addC, approveC, rejectC, removeC)
	return cmd
}

func newSitesCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	pv := newPenViewRunner(u, h.penView)
	lr := newLockRunner(u, h.lock)
	var (
		pen    string
		subPen string
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "sites",
		Short: "List and manage shared sites in a pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSites(cmdContext(cmd), pen, subPen, asJSON)
		},
	}
	cmd.PersistentFlags().StringVar(&pen, "pen", "", "which pen to manage (short name or full zone; or set HOGMAN_PEN)")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output as JSON")
	cmd.Flags().StringVar(&subPen, "subpen", "", "filter sites to one sub-pen slug")

	listC := &cobra.Command{
		Use:   "list",
		Short: "List shared sites in a joined pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSites(cmdContext(cmd), pen, subPen, asJSON)
		},
	}
	listC.Flags().StringVar(&subPen, "subpen", "", "filter sites to one sub-pen slug")

	var approveSiteSAS string
	approveC := &cobra.Command{
		Use:   "approve <fqdn> <device-or-nodekey>",
		Short: "Approve a hosted site or server control panel after out-of-band Site SAS verification",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runApproveSite(cmdContext(cmd), pen, args[0], args[1], approveSiteSAS, asJSON)
		},
	}
	approveC.Flags().StringVar(&approveSiteSAS, "sas", "", "6-digit out-of-band Site SAS fingerprint shown on the server (e.g. 123-456)")

	noteC := &cobra.Command{
		Use:   "note <site-name> <note>",
		Short: "Update or clear the directory description note for a site",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSitesNote(cmdContext(cmd), pen, args[0], args[1], asJSON)
		},
	}

	removeC := &cobra.Command{
		Use:   "remove <site-name-or-fqdn>",
		Short: "Remove a site from the pen directory and unshare it in Pen Lock",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSitesRemove(cmdContext(cmd), pen, args[0], o.yes, asJSON, lr.svc)
		},
	}

	cmd.AddCommand(listC, approveC, noteC, removeC)
	return cmd
}

func newActivityCmd(h cliHandlers, u *ui.UI) *cobra.Command {
	pv := newPenViewRunner(u, h.penView)
	var (
		pen    string
		limit  int
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "activity",
		Short: "Show recent pen activity and audit log",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runActivity(cmdContext(cmd), pen, limit, asJSON)
		},
	}
	cmd.Flags().StringVar(&pen, "pen", "", "which pen to inspect (short name or full zone; or set HOGMAN_PEN)")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum number of entries to display (0 for all returned)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output activity log as JSON")
	return cmd
}

func newPenCmd(h cliHandlers, u *ui.UI) *cobra.Command {
	pv := newPenViewRunner(u, h.penView)
	var (
		pen    string
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "pen",
		Short: "Manage pen billing and lifecycle",
		Args:  cobra.ArbitraryArgs,
		RunE:  requireSubcommandRunE,
	}
	cmd.PersistentFlags().StringVar(&pen, "pen", "", "which pen to manage (short name or full zone; or set HOGMAN_PEN)")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output as JSON")

	renewC := &cobra.Command{
		Use:   "renew",
		Short: "Generate a renewal checkout link for this pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runPenRenew(cmdContext(cmd), pen, asJSON)
		},
	}

	var confirmPen string
	deleteC := &cobra.Command{
		Use:   "delete",
		Short: "Permanently delete a pen (owner only; requires exact pen short name confirmation)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runPenDelete(cmdContext(cmd), pen, confirmPen, asJSON)
		},
	}
	deleteC.Flags().StringVar(&confirmPen, "confirm", "", "exact pen short name required to confirm permanent deletion (--yes is not accepted)")

	cmd.AddCommand(renewC, deleteC)
	return cmd
}
