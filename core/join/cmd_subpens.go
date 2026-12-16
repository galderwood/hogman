package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type cliSubPensListOutputJSON struct {
	Pen            string                     `json:"pen"`
	Me             cliPenViewMeJSON           `json:"me"`
	PenLockEnabled bool                       `json:"pen_lock_enabled"`
	SubPens        []agent.DashboardSubPenDTO `json:"subpens"`
}

type cliSubPenShowOutputJSON struct {
	Pen            string                   `json:"pen"`
	Me             cliPenViewMeJSON         `json:"me"`
	PenLockEnabled bool                     `json:"pen_lock_enabled"`
	SubPen         agent.DashboardSubPenDTO `json:"subpen"`
	Sites          []cliSiteItemJSON        `json:"sites"`
}

const (
	maxCLISubPenDisplayNameRunes = 64
	maxCLISubPenDescriptionRunes = 240
)

type cliSubPenMutationOutputJSON struct {
	OK             bool     `json:"ok"`
	Pen            string   `json:"pen"`
	Slug           string   `json:"slug"`
	Handle         string   `json:"handle,omitempty"`
	ReleasedShares []string `json:"released_shares,omitempty"`
	PolicySeq      uint64   `json:"policy_seq,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

type cliSubPenActionOutputJSON struct {
	OK        bool                     `json:"ok"`
	Pen       string                   `json:"pen"`
	SubPen    agent.DashboardSubPenDTO `json:"subpen"`
	PolicySeq uint64                   `json:"policy_seq,omitempty"`
	Warnings  []string                 `json:"warnings,omitempty"`
}

func sanitizeCLIText(raw string) string {
	return penapi.SanitizeAPIErrorMsg(raw)
}

func sanitizeCLISlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = sanitizeCLIText(s)
	}
	return out
}

func validateCLISubPenText(flagName, raw string, maxRunes int) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > maxRunes {
		return "", usageErrorf("%s exceeds %d characters", flagName, maxRunes)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", usageErrorf("%s contains disallowed control characters", flagName)
		}
	}
	return s, nil
}

func printSubPenWarnings(u *ui.UI, warnings []string) {
	for _, w := range warnings {
		if clean := sanitizeCLIText(w); clean != "" {
			u.Say("  ⚠ %s", clean)
		}
	}
}

func formatSubPenRPCError(err error, forceHint string) error {
	if err == nil {
		return nil
	}
	var rpcErr *agent.PenLockRPCError
	if errors.As(err, &rpcErr) && len(rpcErr.ActiveShares) > 0 {
		msg := sanitizeCLIText(rpcErr.Error())
		if msg == "" {
			msg = "sub-pen has active shares"
		}
		var b strings.Builder
		b.WriteString(msg)
		b.WriteString("\n  Active shares: ")
		b.WriteString(strings.Join(sanitizeCLISlice(rpcErr.ActiveShares), ", "))
		if forceHint != "" {
			b.WriteString("\n  ")
			b.WriteString(forceHint)
		}
		return errorf("%s", b.String())
	}
	return wrapPenViewError(err)
}

func normalizeSubPenSlugArg(raw string) (string, error) {
	if err := RejectSeedBearingArgv(raw); err != nil {
		return "", err
	}
	if mayContainSecretArg(raw) {
		return "", usageErrorf("invalid sub-pen slug")
	}
	slug := strings.ToLower(strings.TrimSpace(raw))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return "", usageErrorf("invalid sub-pen slug %q: %v", slug, err)
	}
	return slug, nil
}

func normalizeSubPenHandleArg(raw string) (string, error) {
	if err := RejectSeedBearingArgv(raw); err != nil {
		return "", err
	}
	if mayContainSecretArg(raw) {
		return "", usageErrorf("invalid member handle")
	}
	h := strings.ToLower(strings.TrimSpace(raw))
	if err := penlock.ValidateHandle(h); err != nil {
		return "", usageErrorf("invalid member handle %q: %v", h, err)
	}
	return h, nil
}

func parseSubPenMembersCSV(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		h, err := normalizeSubPenHandleArg(p)
		if err != nil {
			return nil, err
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

func (r *penViewRunner) runSubPensList(ctx context.Context, pen string, asJSON bool) error {
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading sub-pens")
	if err != nil {
		return err
	}
	subpens := slices.Clone(ov.SubPens)
	if subpens == nil {
		subpens = []agent.DashboardSubPenDTO{}
	}
	slices.SortFunc(subpens, func(a, b agent.DashboardSubPenDTO) int {
		return strings.Compare(a.Slug, b.Slug)
	})

	out := cliSubPensListOutputJSON{
		Pen:            ov.Pen.Zone,
		Me:             meViewFromDTO(ov.Me),
		PenLockEnabled: ov.Pen.PenLockEnabled,
		SubPens:        subpens,
	}
	if asJSON {
		return r.ui.WriteJSON(out)
	}

	r.ui.Say("Pen: %s (Pen Lock: %s)", orDash(out.Pen), penLockEnabledLabel(out.PenLockEnabled))
	if len(subpens) == 0 {
		r.ui.Say("")
		r.ui.Say("No sub-pens on %s.", orDash(out.Pen))
		return nil
	}

	r.ui.Say("")
	rows := make([][]string, 0, len(subpens))
	for _, sp := range subpens {
		role := sanitizeCLIText(sp.MyRole)
		if !sp.IsMember {
			role = "not a member"
		}
		rows = append(rows, []string{
			sanitizeCLIText(sp.Slug),
			orDash(sanitizeCLIText(sp.DisplayName)),
			orDash(role),
			strconv.Itoa(sp.MemberCount),
			strconv.Itoa(sp.ShareCount),
			strconv.Itoa(sp.PendingSiteCount),
		})
	}
	renderAlignedTable(r.ui, "", []string{"SLUG", "NAME", "ROLE", "MEMBERS", "SHARES", "PENDING"}, rows)
	return nil
}

func (r *penViewRunner) runSubPenShow(ctx context.Context, pen, rawSlug string, asJSON bool) error {
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading sub-pen")
	if err != nil {
		return err
	}

	var found *agent.DashboardSubPenDTO
	for i := range ov.SubPens {
		if strings.EqualFold(strings.TrimSpace(ov.SubPens[i].Slug), slug) {
			sp := ov.SubPens[i]
			found = &sp
			break
		}
	}
	if found == nil {
		return errorf("sub-pen %q not found on %s", slug, orDash(ov.Pen.Zone))
	}

	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ov.Pen.Zone), "."))
	sites := make([]cliSiteItemJSON, 0)
	for _, s := range ov.Sites {
		if !strings.EqualFold(strings.TrimSpace(s.SubPen), slug) {
			continue
		}
		fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.FQDN), "."))
		name := strings.TrimSpace(s.ShortName)
		if name == "" && fqdn != "" && normZone != "" {
			name = strings.TrimSuffix(fqdn, "."+normZone)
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
			SubPen:            slug,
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
		return strings.Compare(a.FQDN, b.FQDN)
	})

	out := cliSubPenShowOutputJSON{
		Pen:            ov.Pen.Zone,
		Me:             meViewFromDTO(ov.Me),
		PenLockEnabled: ov.Pen.PenLockEnabled,
		SubPen:         *found,
		Sites:          sites,
	}
	if asJSON {
		return r.ui.WriteJSON(out)
	}

	r.ui.Say("Sub-pen: %s (%s) on %s", sanitizeCLIText(found.Slug), orDash(sanitizeCLIText(found.DisplayName)), orDash(sanitizeCLIText(ov.Pen.Zone)))
	if cleanDesc := sanitizeCLIText(found.Description); cleanDesc != "" {
		r.ui.Say("Description: %s", cleanDesc)
	}
	if found.IsMember {
		r.ui.Say("Your role: %s", orDash(sanitizeCLIText(found.MyRole)))
	} else {
		r.ui.Say("Your role: not a member (parent owner)")
	}

	r.ui.Say("")
	r.ui.Say("Members (%d):", len(found.Members))
	if len(found.Members) == 0 {
		r.ui.Say("  (none)")
	} else {
		rows := make([][]string, 0, len(found.Members))
		for _, m := range found.Members {
			rows = append(rows, []string{orDash(sanitizeCLIText(m.Handle)), orDash(sanitizeCLIText(m.Role))})
		}
		renderAlignedTable(r.ui, "  ", []string{"HANDLE", "ROLE"}, rows)
	}

	r.ui.Say("")
	r.ui.Say("Sites (%d):", len(sites))
	if len(sites) == 0 {
		r.ui.Say("  (none)")
	} else {
		rows := make([][]string, 0, len(sites))
		for _, s := range sites {
			rows = append(rows, []string{
				sanitizeCLIText(s.Name),
				orDash(sanitizeCLIText(s.URL)),
				orDash(sanitizeCLIText(s.RunBy)),
				sanitizeCLIText(s.Status),
				orDash(sanitizeCLIText(s.Note)),
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"NAME", "URL", "RUN BY", "STATUS", "NOTE"}, rows)
	}
	return nil
}

func (r *penViewRunner) runSubPenCreate(ctx context.Context, pen, rawSlug, name, description, membersCSV string, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	cleanName, err := validateCLISubPenText("--name", name, maxCLISubPenDisplayNameRunes)
	if err != nil {
		return err
	}
	cleanDesc, err := validateCLISubPenText("--description", description, maxCLISubPenDescriptionRunes)
	if err != nil {
		return err
	}
	handles, err := parseSubPenMembersCSV(membersCSV)
	if err != nil {
		return err
	}
	zone, resp, err := r.svc.CreateSubPen(ctx, qPen, agent.DashboardSubPenCreateReq{
		Slug:          slug,
		DisplayName:   cleanName,
		Description:   cleanDesc,
		MemberHandles: handles,
	})
	if err != nil {
		return formatSubPenRPCError(err, "")
	}
	if resp == nil {
		return errorf("create sub-pen returned empty response")
	}
	if asJSON {
		return r.ui.WriteJSON(cliSubPenActionOutputJSON{
			OK:        true,
			Pen:       zone,
			SubPen:    resp.SubPen,
			PolicySeq: resp.PolicySeq,
			Warnings:  resp.Warnings,
		})
	}
	r.ui.Say("✓ Created sub-pen %s (%s) on %s (%d member(s))", sanitizeCLIText(resp.SubPen.Slug), orDash(sanitizeCLIText(resp.SubPen.DisplayName)), orDash(sanitizeCLIText(zone)), resp.SubPen.MemberCount)
	printSubPenWarnings(r.ui, resp.Warnings)
	return nil
}

func (r *penViewRunner) runSubPenAddMember(ctx context.Context, pen, rawSlug, rawHandle string, asAdmin, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	handle, err := normalizeSubPenHandleArg(rawHandle)
	if err != nil {
		return err
	}
	role := "member"
	if asAdmin {
		role = "admin"
	}
	zone, resp, err := r.svc.AddSubPenMember(ctx, qPen, agent.DashboardSubPenAddMemberReq{
		Slug:   slug,
		Handle: handle,
		Role:   role,
	})
	if err != nil {
		return formatSubPenRPCError(err, "")
	}
	if resp == nil {
		return errorf("add sub-pen member returned empty response")
	}
	if asJSON {
		return r.ui.WriteJSON(cliSubPenActionOutputJSON{
			OK:        true,
			Pen:       zone,
			SubPen:    resp.SubPen,
			PolicySeq: resp.PolicySeq,
			Warnings:  resp.Warnings,
		})
	}
	r.ui.Say("✓ Added %s to sub-pen %s as %s on %s", handle, slug, role, orDash(sanitizeCLIText(zone)))
	printSubPenWarnings(r.ui, resp.Warnings)
	return nil
}

func (r *penViewRunner) runSubPenRemoveMember(ctx context.Context, pen, rawSlug, rawHandle string, force, yes, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	handle, err := normalizeSubPenHandleArg(rawHandle)
	if err != nil {
		return err
	}
	if force && !yes {
		if !r.ui.IsTerminal() {
			return errorf("force-removing %s from sub-pen %s requires interactive confirmation or --yes", handle, slug)
		}
		if !r.ui.Confirm(fmt.Sprintf("Remove %s from sub-pen %s and release any shares they host in it?", handle, slug)) {
			return errorf("aborted: sub-pen member removal cancelled")
		}
	}
	zone, resp, err := r.svc.RemoveSubPenMember(ctx, qPen, agent.DashboardSubPenRemoveMemberReq{
		Slug:   slug,
		Handle: handle,
		Force:  force,
	})
	if err != nil {
		return formatSubPenRPCError(err, fmt.Sprintf("Re-run with --force to release those shares and remove %s.", handle))
	}
	if resp == nil {
		return errorf("remove sub-pen member returned empty response")
	}
	if asJSON {
		return r.ui.WriteJSON(cliSubPenMutationOutputJSON{
			OK:             true,
			Pen:            zone,
			Slug:           slug,
			Handle:         handle,
			ReleasedShares: resp.ReleasedShares,
			PolicySeq:      resp.PolicySeq,
			Warnings:       resp.Warnings,
		})
	}
	r.ui.Say("✓ Removed %s from sub-pen %s on %s", handle, slug, orDash(sanitizeCLIText(zone)))
	if len(resp.ReleasedShares) > 0 {
		r.ui.Say("  Released shares: %s", strings.Join(sanitizeCLISlice(resp.ReleasedShares), ", "))
	}
	printSubPenWarnings(r.ui, resp.Warnings)
	return nil
}

func (r *penViewRunner) runSubPenSetRole(ctx context.Context, pen, rawSlug, rawHandle, rawRole string, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	handle, err := normalizeSubPenHandleArg(rawHandle)
	if err != nil {
		return err
	}
	if err := RejectSeedBearingArgv(rawRole); err != nil {
		return err
	}
	if mayContainSecretArg(rawRole) {
		return usageErrorf("role must be 'member' or 'admin'")
	}
	role := strings.ToLower(strings.TrimSpace(rawRole))
	if role != "member" && role != "admin" {
		return usageErrorf("role must be 'member' or 'admin' (got %q)", sanitizeCLIText(rawRole))
	}
	zone, resp, err := r.svc.SetSubPenMemberRole(ctx, qPen, agent.DashboardSubPenSetRoleReq{
		Slug:   slug,
		Handle: handle,
		Role:   role,
	})
	if err != nil {
		return formatSubPenRPCError(err, "")
	}
	if resp == nil {
		return errorf("set sub-pen member role returned empty response")
	}
	if asJSON {
		return r.ui.WriteJSON(cliSubPenActionOutputJSON{
			OK:        true,
			Pen:       zone,
			SubPen:    resp.SubPen,
			PolicySeq: resp.PolicySeq,
			Warnings:  resp.Warnings,
		})
	}
	r.ui.Say("✓ Set %s role in sub-pen %s to %s on %s", handle, slug, role, orDash(sanitizeCLIText(zone)))
	printSubPenWarnings(r.ui, resp.Warnings)
	return nil
}

func (r *penViewRunner) runSubPenLeave(ctx context.Context, pen, rawSlug string, force, yes, asJSON bool) error {
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading identity")
	if err != nil {
		return err
	}
	handle := strings.ToLower(strings.TrimSpace(ov.Me.Handle))
	if handle == "" {
		return errorf("could not determine your handle on %s", orDash(ov.Pen.Zone))
	}
	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("leaving sub-pen %s requires interactive confirmation or --yes", slug)
		}
		prompt := fmt.Sprintf("Leave sub-pen %s on %s?", slug, orDash(ov.Pen.Zone))
		if force {
			prompt = fmt.Sprintf("Leave sub-pen %s on %s and release any shares you host in it?", slug, orDash(ov.Pen.Zone))
		}
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: leave sub-pen cancelled")
		}
	}
	return r.runSubPenRemoveMember(ctx, pen, slug, handle, force, true, asJSON)
}

func (r *penViewRunner) runSubPenDelete(ctx context.Context, pen, rawSlug string, force, yes, asJSON bool) error {
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	slug, err := normalizeSubPenSlugArg(rawSlug)
	if err != nil {
		return err
	}
	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("deleting sub-pen %s requires interactive confirmation or --yes", slug)
		}
		prompt := fmt.Sprintf("Permanently delete sub-pen %s? This slug cannot be reused later.", slug)
		if force {
			prompt = fmt.Sprintf("Permanently delete sub-pen %s and release all active shares in it? This slug cannot be reused later.", slug)
		}
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: sub-pen deletion cancelled")
		}
	}
	zone, resp, err := r.svc.DeleteSubPen(ctx, qPen, agent.DashboardSubPenDeleteReq{
		Slug:  slug,
		Force: force,
	})
	if err != nil {
		return formatSubPenRPCError(err, "Re-run with --force to release those shares and delete the sub-pen.")
	}
	if resp == nil {
		return errorf("delete sub-pen returned empty response")
	}
	if asJSON {
		return r.ui.WriteJSON(cliSubPenMutationOutputJSON{
			OK:             true,
			Pen:            zone,
			Slug:           slug,
			ReleasedShares: resp.ReleasedShares,
			PolicySeq:      resp.PolicySeq,
			Warnings:       resp.Warnings,
		})
	}
	r.ui.Say("✓ Deleted sub-pen %s on %s", slug, orDash(sanitizeCLIText(zone)))
	if len(resp.ReleasedShares) > 0 {
		r.ui.Say("  Released shares: %s", strings.Join(sanitizeCLISlice(resp.ReleasedShares), ", "))
	}
	printSubPenWarnings(r.ui, resp.Warnings)
	return nil
}

func newSubPensCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	pv := newPenViewRunner(u, h.penView)
	var (
		pen    string
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "subpens",
		Short: "Create and manage private sub-pens inside a pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPensList(cmdContext(cmd), pen, asJSON)
		},
	}
	cmd.PersistentFlags().StringVar(&pen, "pen", "", "which pen to manage (short name or full zone; or set HOGMAN_PEN)")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output as JSON")

	listC := &cobra.Command{
		Use:   "list",
		Short: "List sub-pens in a joined pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPensList(cmdContext(cmd), pen, asJSON)
		},
	}

	showC := &cobra.Command{
		Use:   "show <slug>",
		Short: "Show details, members, and sites in a sub-pen",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenShow(cmdContext(cmd), pen, args[0], asJSON)
		},
	}

	var (
		createName    string
		createDesc    string
		createMembers string
	)
	createC := &cobra.Command{
		Use:   "create <slug>",
		Short: "Create a new sub-pen",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenCreate(cmdContext(cmd), pen, args[0], createName, createDesc, createMembers, asJSON)
		},
	}
	createC.Flags().StringVar(&createName, "name", "", "display name for the sub-pen")
	createC.Flags().StringVar(&createDesc, "description", "", "short description of the sub-pen")
	createC.Flags().StringVar(&createMembers, "members", "", "comma-separated parent member handles to add initially")

	var addAdmin bool
	addC := &cobra.Command{
		Use:   "add <slug> <handle>",
		Short: "Add a parent pen member to a sub-pen",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenAddMember(cmdContext(cmd), pen, args[0], args[1], addAdmin, asJSON)
		},
	}
	addC.Flags().BoolVar(&addAdmin, "admin", false, "grant sub-pen admin role (unlocked pens)")

	var removeForce bool
	removeC := &cobra.Command{
		Use:   "remove <slug> <handle>",
		Short: "Remove a member from a sub-pen",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenRemoveMember(cmdContext(cmd), pen, args[0], args[1], removeForce, o.yes, asJSON)
		},
	}
	removeC.Flags().BoolVar(&removeForce, "force", false, "release active shares hosted by this member in the sub-pen before removing")

	roleC := &cobra.Command{
		Use:   "role <slug> <handle> <member|admin>",
		Short: "Change a member's role inside a sub-pen",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenSetRole(cmdContext(cmd), pen, args[0], args[1], args[2], asJSON)
		},
	}

	var leaveForce bool
	leaveC := &cobra.Command{
		Use:   "leave <slug>",
		Short: "Leave a sub-pen",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenLeave(cmdContext(cmd), pen, args[0], leaveForce, o.yes, asJSON)
		},
	}
	leaveC.Flags().BoolVar(&leaveForce, "force", false, "release active shares you host in this sub-pen before leaving")

	var deleteForce bool
	deleteC := &cobra.Command{
		Use:   "delete <slug>",
		Short: "Permanently delete a sub-pen",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return pv.runSubPenDelete(cmdContext(cmd), pen, args[0], deleteForce, o.yes, asJSON)
		},
	}
	deleteC.Flags().BoolVar(&deleteForce, "force", false, "release all active shares in the sub-pen before deleting")

	cmd.AddCommand(listC, showC, createC, addC, removeC, roleC, leaveC, deleteC)
	return cmd
}
