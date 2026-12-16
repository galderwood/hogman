package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/console"
	"github.com/galderwood/hogman/core/join/internal/dashboard"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// serversClient is the shared headless local orchestration surface implemented
// directly by *dashboard.Client so CLI and web dashboard share identical
// WireGuard (:41645) host proof-of-possession and cross-pen split-plane logic.
type serversClient interface {
	ListServers(ctx context.Context) (*dashboard.ServersResponse, error)
	ServerOverview(ctx context.Context, primaryZone, consoleFQDN string, allPorts bool) (json.RawMessage, error)
	ServerFolders(ctx context.Context, primaryZone, consoleFQDN, dirPath string) (json.RawMessage, error)
	ServerShare(ctx context.Context, req dashboard.ServerShareRequest) (*agent.DashboardMachineShareResp, error)
	ServerStopShare(ctx context.Context, req dashboard.ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error)
}

var _ serversClient = (*dashboard.Client)(nil)

func newDefaultServersClient() serversClient {
	return dashboard.NewClient(state.ConfigBase())
}

type serversRunner struct {
	ui  *ui.UI
	svc serversClient
}

func newServersRunner(u *ui.UI, svc serversClient) *serversRunner {
	if u == nil {
		u = ui.Default()
	}
	if svc == nil {
		svc = newDefaultServersClient()
	}
	return &serversRunner{ui: u, svc: svc}
}

func formatServerAPIError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *dashboard.APIError
	if errors.As(err, &apiErr) {
		msg := strings.TrimSpace(apiErr.Message)
		if msg == "" {
			msg = "server request failed"
		}
		if apiErr.ConfirmToken != "" {
			var b strings.Builder
			b.WriteString(msg)
			if strings.TrimSpace(apiErr.Reason) != "" {
				b.WriteString("\n  Reason: ")
				b.WriteString(strings.TrimSpace(apiErr.Reason))
			}
			b.WriteString("\n  To confirm anyway, re-run with: --confirm-dangerous-target ")
			b.WriteString(apiErr.ConfirmToken)
			return errorf("%s", b.String())
		}
		if strings.TrimSpace(apiErr.Reason) != "" {
			return errorf("%s (%s)", msg, strings.TrimSpace(apiErr.Reason))
		}
		return errorf("%s", msg)
	}
	return wrapPenViewError(err)
}

func detectRemoteShareKind(target string) string {
	t := strings.TrimSpace(target)
	if isPurePortNumber(t) {
		return "port"
	}
	lower := strings.ToLower(t)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return "url"
	}
	return "folder"
}

func isPurePortNumber(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func (r *serversRunner) resolveServer(ctx context.Context, rawQuery, rawPrimaryPen string, asJSON bool) (*dashboard.ServerSummary, error) {
	query := strings.TrimSpace(rawQuery)
	if query == "" {
		return nil, usageErrorf("server name or console FQDN is required")
	}
	primaryQ := strings.TrimSpace(rawPrimaryPen)
	if primaryQ != "" {
		if mayContainSecretArg(primaryQ) {
			return nil, usageErrorf("invalid --primary pen: invalid pen name %q: must be a DNS name or short pen label (letters, digits, dashes, dots)", "[redacted]")
		}
		var err error
		primaryQ, err = link.ValidatePenQuery(primaryQ)
		if err != nil {
			return nil, usageErrorf("invalid --primary pen: %v", err)
		}
	}

	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Finding server %s", redactSecretArg(query))
	}
	resp, err := r.svc.ListServers(ctx)
	sp.Stop()
	if err != nil {
		return nil, formatServerAPIError(err)
	}
	if resp == nil || len(resp.Servers) == 0 {
		return nil, errorf("no managed servers found across your joined pens")
	}

	pool := make([]dashboard.ServerSummary, 0, len(resp.Servers))
	for _, srv := range resp.Servers {
		if primaryQ != "" && !link.PenMatchesQuery(srv.PrimaryZone, "", primaryQ) {
			continue
		}
		pool = append(pool, srv)
	}
	if len(pool) == 0 {
		return nil, errorf("no managed servers found with primary pen matching %q", primaryQ)
	}

	queryNorm := strings.ToLower(strings.TrimSuffix(query, "."))
	queryHex, isHex := parseNodeKeyQueryHex(query)

	seenID := make(map[string]bool)
	var matches []dashboard.ServerSummary
	for _, srv := range pool {
		if seenID[srv.ID] {
			continue
		}
		fqdnNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(srv.ConsoleFQDN), "."))
		matched := strings.EqualFold(srv.ID, query) ||
			(fqdnNorm != "" && fqdnNorm == queryNorm) ||
			(srv.ShortName != "" && strings.EqualFold(srv.ShortName, query)) ||
			(srv.Label != "" && strings.EqualFold(srv.Label, query)) ||
			(srv.Hostname != "" && strings.EqualFold(srv.Hostname, query)) ||
			(isHex && strings.EqualFold(srv.NodePubKeyHex, queryHex))
		if matched {
			seenID[srv.ID] = true
			matches = append(matches, srv)
		}
	}

	if len(matches) == 0 {
		avail := make([]string, 0, len(pool))
		for _, srv := range pool {
			name := srv.Label
			if name == "" {
				name = srv.Hostname
			}
			avail = append(avail, fmt.Sprintf("%s (%s)", orDash(name), orDash(srv.PrimaryShortName)))
		}
		return nil, errorf("no managed server matching %q found (available: %s)", redactSecretArg(query), strings.Join(avail, ", "))
	}
	if len(matches) > 1 {
		desc := make([]string, 0, len(matches))
		for _, m := range matches {
			desc = append(desc, fmt.Sprintf("%s [primary=%s, console=%s]", orDash(m.Label), orDash(m.PrimaryShortName), m.ConsoleFQDN))
		}
		return nil, errorf("%q matches multiple servers (%s); pass --primary <pen> or the full console FQDN", redactSecretArg(query), strings.Join(desc, "; "))
	}
	return &matches[0], nil
}

func resolveServerTargetPen(srv *dashboard.ServerSummary, rawTargetPen string) (*dashboard.ServerPenSummary, error) {
	q := strings.TrimSpace(rawTargetPen)
	if q == "" {
		for i := range srv.Pens {
			if srv.Pens[i].Zone == srv.PrimaryZone || srv.Pens[i].Primary {
				return &srv.Pens[i], nil
			}
		}
		return &dashboard.ServerPenSummary{
			Zone:          srv.PrimaryZone,
			ShortName:     srv.PrimaryShortName,
			Primary:       true,
			NodePubKeyHex: srv.NodePubKeyHex,
			VerifiedInPen: true,
			CanShare:      srv.CanManage,
		}, nil
	}
	if mayContainSecretArg(q) {
		return nil, usageErrorf("invalid --pen: invalid pen name %q: must be a DNS name or short pen label (letters, digits, dashes, dots)", "[redacted]")
	}
	clean, err := link.ValidatePenQuery(q)
	if err != nil {
		return nil, usageErrorf("invalid --pen: %v", err)
	}
	var matches []*dashboard.ServerPenSummary
	for i := range srv.Pens {
		if link.PenMatchesQuery(srv.Pens[i].Zone, "", clean) {
			matches = append(matches, &srv.Pens[i])
		}
	}
	if len(matches) == 0 {
		connected := make([]string, 0, len(srv.Pens))
		for _, p := range srv.Pens {
			if p.ShortName != "" {
				connected = append(connected, p.ShortName)
			} else {
				connected = append(connected, p.Zone)
			}
		}
		return nil, errorf("server %q is not connected to pen %q (connected pens: %s)", orDash(srv.Label), clean, formatListOrNone(connected))
	}
	if len(matches) > 1 {
		zones := make([]string, 0, len(matches))
		for _, m := range matches {
			zones = append(zones, m.Zone)
		}
		return nil, errorf("%q matches multiple pens on server %q (%s); pass the full zone", clean, orDash(srv.Label), strings.Join(zones, ", "))
	}
	return matches[0], nil
}

// ------------------------------------------------------ hogman servers list --

func (r *serversRunner) runList(ctx context.Context, asJSON bool) error {
	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Loading managed servers")
	}
	resp, err := r.svc.ListServers(ctx)
	sp.Stop()
	if err != nil {
		return formatServerAPIError(err)
	}
	if resp == nil {
		resp = &dashboard.ServersResponse{
			Servers:         []dashboard.ServerSummary{},
			SharesOnlyLinks: map[string]string{},
		}
	}
	if resp.Servers == nil {
		resp.Servers = []dashboard.ServerSummary{}
	}
	if resp.SharesOnlyLinks == nil {
		resp.SharesOnlyLinks = map[string]string{}
	}
	if asJSON {
		return r.ui.WriteJSON(resp)
	}

	if len(resp.Servers) == 0 {
		r.ui.Say("No managed servers found across your joined pens.")
		return nil
	}

	rows := make([][]string, 0, len(resp.Servers))
	for _, srv := range resp.Servers {
		name := strings.TrimSpace(srv.Label)
		if name == "" {
			name = strings.TrimSpace(srv.Hostname)
		}
		primary := strings.TrimSpace(srv.PrimaryShortName)
		if primary == "" {
			primary = link.ShortPenLabel(srv.PrimaryZone)
		}
		penLabels := make([]string, 0, len(srv.Pens))
		for _, p := range srv.Pens {
			lbl := strings.TrimSpace(p.ShortName)
			if lbl == "" {
				lbl = link.ShortPenLabel(p.Zone)
			}
			if !p.VerifiedInPen {
				lbl += " (unverified)"
			}
			penLabels = append(penLabels, lbl)
		}
		rows = append(rows, []string{
			orDash(name),
			orDash(primary),
			formatListOrNone(penLabels),
			formatOnlineStatus(srv.Online),
			strconv.Itoa(srv.TotalShares),
		})
	}
	renderAlignedTable(r.ui, "", []string{"NAME", "PRIMARY PEN", "CONNECTED PENS", "STATUS", "SHARES"}, rows)
	return nil
}

// --------------------------------------------------- hogman servers inspect --

func (r *serversRunner) runInspect(ctx context.Context, rawServer, primaryPen string, allPorts, asJSON bool) error {
	srv, err := r.resolveServer(ctx, rawServer, primaryPen, asJSON)
	if err != nil {
		return err
	}

	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Inspecting %s", orDash(srv.Label))
	}
	raw, err := r.svc.ServerOverview(ctx, srv.PrimaryZone, srv.ConsoleFQDN, allPorts)
	sp.Stop()
	if err != nil {
		return formatServerAPIError(err)
	}
	if asJSON {
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = json.RawMessage("{}")
		}
		return r.ui.WriteJSON(json.RawMessage(raw))
	}

	ov, err := dashboard.DecodeServerOverview(raw)
	if err != nil {
		return errorf("could not parse server overview: %v", err)
	}

	host := strings.TrimSpace(ov.Hostname)
	if host == "" {
		host = srv.Hostname
	}
	title := orDash(srv.Label)
	if host != "" && !strings.EqualFold(host, title) {
		title += " (" + host + ")"
	}
	if ov.Platform != "" {
		title += " [" + ov.Platform + "]"
	}
	r.ui.Say("Server:      %s", title)
	r.ui.Say("Primary pen: %s", orDash(srv.PrimaryZone))
	r.ui.Say("Console:     https://%s/", srv.ConsoleFQDN)

	// Connected pens
	r.ui.Say("")
	r.ui.Say("Connected pens (%d):", len(ov.Pens))
	if len(ov.Pens) == 0 {
		r.ui.Say("  (none)")
	} else {
		rows := make([][]string, 0, len(ov.Pens))
		for _, p := range ov.Pens {
			role := "secondary"
			if p.Primary {
				role = "primary"
			}
			ver := "unverified"
			if p.VerifiedInPen {
				ver = "verified"
			}
			canSh := "no"
			if p.CanShare {
				canSh = "yes"
			}
			rows = append(rows, []string{
				orDash(p.ShortName),
				p.Zone,
				role,
				ver,
				canSh,
				strconv.Itoa(p.ShareCount),
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"PEN", "ZONE", "ROLE", "TRUST", "CAN SHARE", "SHARES"}, rows)
	}

	// Active shares (excluding console routes)
	consoleFQDNs := map[string]bool{strings.ToLower(srv.ConsoleFQDN): true}
	if cf := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ov.ConsoleFQDN), ".")); cf != "" {
		consoleFQDNs[cf] = true
	}
	for _, p := range ov.Pens {
		if cf := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.ConsoleFQDN), ".")); cf != "" {
			consoleFQDNs[cf] = true
		}
	}
	activeShares := collectOverviewShares(ov, consoleFQDNs)

	r.ui.Say("")
	r.ui.Say("Active shares (%d):", len(activeShares))
	if len(activeShares) == 0 {
		r.ui.Say("  (none)")
	} else {
		rows := make([][]string, 0, len(activeShares))
		for _, sh := range activeShares {
			penShort := strings.TrimSpace(sh.PenShort)
			if penShort == "" {
				penShort = link.ShortPenLabel(sh.Zone)
			}
			var flags []string
			if sh.Private {
				flags = append(flags, "private")
			}
			if sh.Unlisted {
				flags = append(flags, "unlisted")
			}
			if sh.PenOnly {
				flags = append(flags, "pen-only")
			}
			if sh.IdentityHeaders {
				flags = append(flags, "identity-headers")
			}
			if sh.PendingSiteApproval != nil {
				flags = append(flags, "pending approval")
			}
			urlStr := sh.URL
			if urlStr == "" && sh.FQDN != "" {
				urlStr = "https://" + sh.FQDN + "/"
			}
			rows = append(rows, []string{
				orDash(sh.Name),
				orDash(penShort),
				orDash(urlStr),
				orDash(sh.Target),
				formatListOrNone(flags),
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"NAME", "PEN", "URL", "TARGET", "FLAGS"}, rows)
	}

	// Running apps / TCP listeners
	apps := filterOverviewApps(ov.Servers, allPorts)
	r.ui.Say("")
	if allPorts {
		r.ui.Say("Listening TCP ports (%d):", len(apps))
	} else {
		r.ui.Say("Known running apps (%d):", len(apps))
	}
	if len(apps) == 0 {
		if allPorts {
			r.ui.Say("  (none detected)")
		} else {
			r.ui.Say("  (no known apps detected; pass --all-ports to list all listening TCP ports)")
		}
	} else {
		rows := make([][]string, 0, len(apps))
		for _, app := range apps {
			label := strings.TrimSpace(app.Label)
			if label == "" {
				label = strings.TrimSpace(app.Process)
			}
			sharedNames := make([]string, 0, len(app.SharedAs))
			for _, ref := range app.SharedAs {
				if ref.FQDN != "" {
					sharedNames = append(sharedNames, ref.FQDN)
				} else if ref.Name != "" {
					sharedNames = append(sharedNames, ref.Name)
				}
			}
			status := formatListOrNone(sharedNames)
			if app.Blocked {
				status = "blocked: " + orDash(app.BlockedReason)
			} else if app.DangerousToken != "" {
				status = "warning: " + orDash(app.DangerousReason)
			}
			rows = append(rows, []string{
				strconv.Itoa(app.Port),
				orDash(label),
				orDash(app.Target),
				orDash(string(app.Exposure)),
				status,
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"PORT", "APP", "TARGET", "EXPOSURE", "SHARED AS / STATUS"}, rows)
	}
	return nil
}

func collectOverviewShares(ov *dashboard.ServerOverview, consoleFQDNs map[string]bool) []console.ShareView {
	if ov == nil {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]console.ShareView, 0)
	add := func(sh console.ShareView) {
		f := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sh.FQDN), "."))
		if f == "" || consoleFQDNs[f] || seen[f] {
			return
		}
		seen[f] = true
		out = append(out, sh)
	}
	for _, sh := range ov.Shares {
		add(sh)
	}
	for _, p := range ov.Pens {
		for _, sh := range p.Shares {
			add(sh)
		}
	}
	return out
}

func filterOverviewApps(servers []console.LocalServer, allPorts bool) []console.LocalServer {
	if allPorts {
		return servers
	}
	out := make([]console.LocalServer, 0, len(servers))
	for _, s := range servers {
		if s.KnownApp || len(s.SharedAs) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// --------------------------------------------------- hogman servers folders --

func (r *serversRunner) runFolders(ctx context.Context, rawServer, dirPath, primaryPen string, asJSON bool) error {
	srv, err := r.resolveServer(ctx, rawServer, primaryPen, asJSON)
	if err != nil {
		return err
	}

	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Listing folders on %s", orDash(srv.Label))
	}
	raw, err := r.svc.ServerFolders(ctx, srv.PrimaryZone, srv.ConsoleFQDN, dirPath)
	sp.Stop()
	if err != nil {
		return formatServerAPIError(err)
	}
	if asJSON {
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = json.RawMessage("{}")
		}
		return r.ui.WriteJSON(json.RawMessage(raw))
	}

	listing, err := dashboard.DecodeServerFolders(raw)
	if err != nil {
		return errorf("could not parse folder listing: %v", err)
	}

	r.ui.Say("Server: %s (%s)", orDash(srv.Label), orDash(srv.PrimaryShortName))
	r.ui.Say("Path:   %s", orDash(listing.Path))
	if listing.Parent != "" {
		r.ui.Say("Parent: %s", listing.Parent)
	}
	if dirPath == "" && len(listing.Shortcuts) > 0 {
		r.ui.Say("")
		r.ui.Say("Shortcuts:")
		rows := make([][]string, 0, len(listing.Shortcuts))
		for _, sc := range listing.Shortcuts {
			rows = append(rows, []string{orDash(sc.Name), orDash(sc.Path)})
		}
		renderAlignedTable(r.ui, "  ", []string{"NAME", "PATH"}, rows)
	}
	r.ui.Say("")
	r.ui.Say("Folders (%d):", len(listing.Dirs))
	if len(listing.Dirs) == 0 {
		r.ui.Say("  (no subfolders)")
	} else {
		rows := make([][]string, 0, len(listing.Dirs))
		for _, d := range listing.Dirs {
			rows = append(rows, []string{orDash(d.Name), orDash(d.Path)})
		}
		renderAlignedTable(r.ui, "  ", []string{"NAME", "PATH"}, rows)
	}
	r.ui.Say("")
	r.ui.Say("Files in this folder: %d", listing.FileCount)
	return nil
}

// ----------------------------------------------------- hogman servers share --

type serverShareCLIOpts struct {
	TargetPen              string
	PrimaryPen             string
	SubPen                 string
	Note                   string
	Private                bool
	Unlisted               bool
	PenOnly                bool
	IdentityHeaders        bool
	KindFolder             bool
	KindPort               bool
	KindURL                bool
	ConfirmDangerousTarget string
	AsJSON                 bool
}

func (r *serversRunner) runShare(ctx context.Context, args []string, opts serverShareCLIOpts) error {
	bin := cliBinaryName()
	kindCount := 0
	kind := ""
	if opts.KindFolder {
		kindCount++
		kind = "folder"
	}
	if opts.KindPort {
		kindCount++
		kind = "port"
	}
	if opts.KindURL {
		kindCount++
		kind = "url"
	}
	if kindCount > 1 {
		return usageErrorf("choose at most one of --folder, --port, or --url")
	}

	var serverArg, shareName, target string
	if opts.Private {
		if len(args) == 3 {
			return usageErrorf("cannot pass a share name with --private; use: %s servers share <server> <target> --private [--note \"Label\"]", bin)
		}
		if len(args) != 2 {
			return usageErrorf("usage: %s servers share <server> <target> --private [--pen <pen>] [--note <text>]", bin)
		}
		serverArg, shareName, target = args[0], "", args[1]
	} else {
		if len(args) != 3 {
			return usageErrorf("usage: %s servers share <server> <name> <target> [--pen <pen>] [--note <text>]", bin)
		}
		serverArg, shareName, target = args[0], strings.TrimSpace(args[1]), args[2]
		if shareName == "" {
			return usageErrorf("share name is required (or pass --private for a random private name)")
		}
	}

	if kind == "" {
		kind = detectRemoteShareKind(target)
	}
	if kind != "folder" {
		target = strings.TrimSpace(target)
	}
	if strings.TrimSpace(target) == "" {
		return usageErrorf("target is required")
	}

	subPen := ""
	if strings.TrimSpace(opts.SubPen) != "" {
		slug, serr := normalizeSubPenSlugArg(opts.SubPen)
		if serr != nil {
			return serr
		}
		subPen = slug
	}

	srv, err := r.resolveServer(ctx, serverArg, opts.PrimaryPen, opts.AsJSON)
	if err != nil {
		return err
	}
	targetPen, err := resolveServerTargetPen(srv, opts.TargetPen)
	if err != nil {
		return err
	}

	req := dashboard.ServerShareRequest{
		PrimaryZone:            srv.PrimaryZone,
		ConsoleFQDN:            srv.ConsoleFQDN,
		TargetZone:             targetPen.Zone,
		Kind:                   kind,
		TargetType:             kind,
		Target:                 target,
		Name:                   shareName,
		SubPen:                 subPen,
		Note:                   strings.TrimSpace(opts.Note),
		Private:                opts.Private,
		Unlisted:               opts.Unlisted,
		PenOnly:                opts.PenOnly,
		IdentityHeaders:        opts.IdentityHeaders,
		ConfirmDangerousTarget: strings.TrimSpace(opts.ConfirmDangerousTarget),
	}
	if targetPen.Zone != srv.PrimaryZone {
		if !targetPen.VerifiedInPen {
			return errorf("server %q is not cryptographically verified on pen %s; cannot share cross-pen", orDash(srv.Label), targetPen.Zone)
		}
		if targetPen.NodePubKeyHex == "" {
			return errorf("server %q is missing a verified node key for pen %s", orDash(srv.Label), targetPen.Zone)
		}
		req.TargetNodePubKeyHex = targetPen.NodePubKeyHex
	}

	var sp *ui.Spinner
	if !opts.AsJSON {
		sp = r.ui.Spin("Sharing %s from %s onto %s", kind, orDash(srv.Label), orDash(targetPen.ShortName))
	}
	resp, err := r.svc.ServerShare(ctx, req)
	sp.Stop()
	if err != nil {
		return formatServerAPIError(err)
	}
	if resp == nil {
		return errorf("server share returned empty response")
	}

	if opts.AsJSON {
		return r.ui.WriteJSON(resp)
	}

	dest := strings.TrimSpace(resp.URL)
	if dest == "" && resp.FQDN != "" {
		dest = "https://" + resp.FQDN + "/"
	}
	r.ui.Say("✓ Shared %s (server: %s, pen: %s)", orDash(dest), orDash(srv.Label), targetPen.Zone)
	if resp.Attested {
		r.ui.Say("  Pen Lock:         verified")
	}
	if strings.TrimSpace(resp.AttestWarning) != "" {
		r.ui.Say("⚠ WARNING: %s", strings.TrimSpace(resp.AttestWarning))
	}
	return nil
}

// ------------------------------------------------------ hogman servers stop --

func (r *serversRunner) runStop(ctx context.Context, rawServer, rawShare, targetPenFlag, primaryPen string, yes, asJSON bool) error {
	shareArg := strings.TrimSpace(rawShare)
	if shareArg == "" {
		return usageErrorf("usage: %s servers stop <server> <name-or-fqdn> [--pen <pen>] [--primary <pen>] [--yes]", cliBinaryName())
	}
	srv, err := r.resolveServer(ctx, rawServer, primaryPen, asJSON)
	if err != nil {
		return err
	}

	rawCandidate := shareArg
	shareNorm := strings.ToLower(strings.TrimSuffix(shareArg, "."))
	var targetPen *dashboard.ServerPenSummary
	if strings.TrimSpace(targetPenFlag) != "" {
		targetPen, err = resolveServerTargetPen(srv, targetPenFlag)
		if err != nil {
			return err
		}
	} else {
		// 1. Check if shareArg already ends with .<pen.Zone> for one of srv.Pens.
		for i := range srv.Pens {
			if strings.HasSuffix(shareNorm, "."+srv.Pens[i].Zone) {
				targetPen = &srv.Pens[i]
				break
			}
		}
		// 2. Single-pen server: unambiguously use the primary pen.
		if targetPen == nil && len(srv.Pens) <= 1 {
			targetPen, err = resolveServerTargetPen(srv, "")
			if err != nil {
				return err
			}
		}
		// 3. Multi-pen server with short name: look up active shares via ServerOverview.
		if targetPen == nil {
			ovRaw, ovErr := r.svc.ServerOverview(ctx, srv.PrimaryZone, srv.ConsoleFQDN, false)
			if ovErr != nil {
				return formatServerAPIError(ovErr)
			}
			ov, decErr := dashboard.DecodeServerOverview(ovRaw)
			if decErr != nil {
				return errorf("could not inspect shares on %s: %v", orDash(srv.Label), decErr)
			}
			consoleFQDNs := map[string]bool{strings.ToLower(srv.ConsoleFQDN): true}
			for _, p := range ov.Pens {
				if cf := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.ConsoleFQDN), ".")); cf != "" {
					consoleFQDNs[cf] = true
				}
			}
			var matched []console.ShareView
			for _, sh := range collectOverviewShares(ov, consoleFQDNs) {
				shFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sh.FQDN), "."))
				shName := strings.ToLower(strings.TrimSpace(sh.Name))
				if shFQDN == shareNorm || shName == shareNorm {
					matched = append(matched, sh)
				}
			}
			if len(matched) == 0 {
				return errorf("no active share matching %q found on server %q (pass --pen <pen> or the full FQDN)", redactSecretArg(shareArg), orDash(srv.Label))
			}
			if len(matched) > 1 {
				fqdns := make([]string, 0, len(matched))
				for _, m := range matched {
					fqdns = append(fqdns, m.FQDN)
				}
				return errorf("%q matches multiple shares on %q (%s); pass --pen <pen> or the full FQDN", redactSecretArg(shareArg), orDash(srv.Label), strings.Join(fqdns, ", "))
			}
			rawCandidate = strings.TrimSpace(matched[0].FQDN)
			shareNorm = strings.ToLower(strings.TrimSuffix(rawCandidate, "."))
			matchedZone := strings.TrimSpace(matched[0].Zone)
			if matchedZone == "" {
				for i := range srv.Pens {
					if strings.HasSuffix(shareNorm, "."+srv.Pens[i].Zone) {
						targetPen = &srv.Pens[i]
						break
					}
				}
			}
			if targetPen == nil {
				targetPen, err = resolveServerTargetPen(srv, matchedZone)
				if err != nil {
					return err
				}
			}
		}
	}

	sn, serr := normalizeSiteShortNameForPen(rawCandidate, targetPen.Zone)
	if serr != nil {
		return serr
	}
	shareName := sn
	shareFQDN := sn + "." + targetPen.Zone

	req := dashboard.ServerStopShareRequest{
		PrimaryZone: srv.PrimaryZone,
		ConsoleFQDN: srv.ConsoleFQDN,
		TargetZone:  targetPen.Zone,
		FQDN:        shareFQDN,
		Name:        shareName,
	}
	if targetPen.Zone != srv.PrimaryZone {
		if !targetPen.VerifiedInPen {
			return errorf("server %q is not cryptographically verified on pen %s; cannot stop share cross-pen", orDash(srv.Label), targetPen.Zone)
		}
		if targetPen.NodePubKeyHex == "" {
			return errorf("server %q is missing a verified node key for pen %s", orDash(srv.Label), targetPen.Zone)
		}
		req.TargetNodePubKeyHex = targetPen.NodePubKeyHex
	}

	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("stopping share %q on server %q requires interactive confirmation on a terminal or --yes", shareFQDN, orDash(srv.Label))
		}
		if !r.ui.Confirm(fmt.Sprintf("Stop share %s on server %s?", shareFQDN, orDash(srv.Label))) {
			return errorf("aborted: stop share cancelled")
		}
	}

	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("Stopping share %s on %s", shareFQDN, orDash(srv.Label))
	}
	resp, err := r.svc.ServerStopShare(ctx, req)
	sp.Stop()
	if err != nil {
		return formatServerAPIError(err)
	}
	if resp == nil {
		return errorf("server stop-share returned empty response")
	}

	if asJSON {
		return r.ui.WriteJSON(resp)
	}

	r.ui.Say("✓ Stopped share %s on %s", shareFQDN, orDash(srv.Label))
	if resp.UnsharedPenLock {
		r.ui.Say("  Pen Lock:         unshare tombstone published (node_pubkey = ∅)")
	}
	if strings.TrimSpace(resp.Warning) != "" {
		r.ui.Say("⚠ WARNING: %s", strings.TrimSpace(resp.Warning))
	}
	return nil
}

// ------------------------------------------------------ Cobra constructor --

func newServersCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	sr := newServersRunner(u, h.servers)
	lr := newLockRunner(u, h.lock)
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "servers",
		Short: "List and manage remote Hogman servers across your pens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return sr.runList(cmdContext(cmd), asJSON)
		},
	}
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output as JSON")

	listC := &cobra.Command{
		Use:   "list",
		Short: "List managed servers across all joined pens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return sr.runList(cmdContext(cmd), asJSON)
		},
	}

	var ccPen string
	connectCodeC := &cobra.Command{
		Use:   "connect-code",
		Short: "Create a one-time setup code to connect an always-on server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return lr.runConnectCode(cmdContext(cmd), ccPen, asJSON)
		},
	}
	connectCodeC.Flags().StringVar(&ccPen, "pen", "", "which pen to connect the server to (short name or full zone; or set HOGMAN_PEN)")

	var (
		inspectPrimary  string
		inspectAllPorts bool
	)
	inspectC := &cobra.Command{
		Use:   "inspect <server>",
		Short: "Inspect a managed server's connected pens, active shares, and running apps",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return sr.runInspect(cmdContext(cmd), args[0], inspectPrimary, inspectAllPorts, asJSON)
		},
	}
	inspectC.Flags().StringVar(&inspectPrimary, "primary", "", "disambiguate server by its primary pen (short name or full zone)")
	inspectC.Flags().BoolVar(&inspectAllPorts, "all-ports", false, "list all listening TCP ports instead of only known apps")

	var foldersPrimary string
	foldersC := &cobra.Command{
		Use:   "folders <server> [path]",
		Short: "Browse shareable folders on a managed server",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dirPath := ""
			if len(args) == 2 {
				dirPath = args[1]
			}
			return sr.runFolders(cmdContext(cmd), args[0], dirPath, foldersPrimary, asJSON)
		},
	}
	foldersC.Flags().StringVar(&foldersPrimary, "primary", "", "disambiguate server by its primary pen (short name or full zone)")

	var shOpts serverShareCLIOpts
	shareC := &cobra.Command{
		Use:   "share <server> [<name>] <target>",
		Short: "Share a folder, port, or local URL from a remote managed server",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := shOpts
			opts.AsJSON = asJSON
			return sr.runShare(cmdContext(cmd), args, opts)
		},
	}
	shareC.Flags().StringVar(&shOpts.TargetPen, "pen", "", "target pen to share onto (defaults to the server's primary pen)")
	shareC.Flags().StringVar(&shOpts.PrimaryPen, "primary", "", "disambiguate server by its primary pen (short name or full zone)")
	shareC.Flags().StringVar(&shOpts.SubPen, "subpen", "", "share inside a specific sub-pen slug")
	shareC.Flags().StringVar(&shOpts.Note, "note", "", "short one-line description shown in the pen directory")
	shareC.Flags().BoolVar(&shOpts.Private, "private", false, "allocate a random private site hostname (omit <name>)")
	shareC.Flags().BoolVar(&shOpts.Unlisted, "unlisted", false, "hide this site from other members in the pen directory")
	shareC.Flags().BoolVar(&shOpts.PenOnly, "pen-only", false, "restrict access to pen members only")
	shareC.Flags().BoolVar(&shOpts.IdentityHeaders, "identity-headers", false, "pass verified X-Hogman-* caller identity headers to the upstream")
	shareC.Flags().BoolVar(&shOpts.KindFolder, "folder", false, "treat <target> explicitly as a folder path")
	shareC.Flags().BoolVar(&shOpts.KindPort, "port", false, "treat <target> explicitly as a local TCP port")
	shareC.Flags().BoolVar(&shOpts.KindURL, "url", false, "treat <target> explicitly as a local HTTP/HTTPS URL")
	shareC.Flags().StringVar(&shOpts.ConfirmDangerousTarget, "confirm-dangerous-target", "", "explicit confirmation token for sharing a flagged sensitive port or path")

	var (
		stopPen     string
		stopPrimary string
	)
	stopC := &cobra.Command{
		Use:   "stop <server> <name-or-fqdn>",
		Short: "Stop an active share running on a managed server",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return sr.runStop(cmdContext(cmd), args[0], args[1], stopPen, stopPrimary, o.yes, asJSON)
		},
	}
	stopC.Flags().StringVar(&stopPen, "pen", "", "target pen hosting the share (required if ambiguous across multiple pens)")
	stopC.Flags().StringVar(&stopPrimary, "primary", "", "disambiguate server by its primary pen (short name or full zone)")

	cmd.AddCommand(listC, connectCodeC, inspectC, foldersC, shareC, stopC)
	return cmd
}
