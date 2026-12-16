package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const penViewRPCTimeout = 20 * time.Second

// penViewService communicates with the running pen agent's dedicated local
// Unix-socket IPC (`/pen-lock/dashboard/*`).
type penViewService interface {
	Overview(ctx context.Context, pen string) (*agent.DashboardOverviewDTO, error)
	AddDevice(ctx context.Context, pen string) (penZone string, resp *agent.DashboardAddDeviceResp, err error)
	RejectNode(ctx context.Context, pen string, req agent.DashboardRejectNodeReq) (penZone string, resp *agent.DashboardRejectNodeResp, err error)
	RemoveDevice(ctx context.Context, pen string, deviceID int64) (penZone string, resp *agent.DashboardRemoveDeviceResp, err error)
	RenameSite(ctx context.Context, pen, siteName, note string) (penZone string, resp *agent.DashboardRenameSiteResp, err error)
	RemoveSite(ctx context.Context, pen string, req agent.DashboardRemoveSiteReq) (penZone string, resp *agent.DashboardRemoveSiteResp, err error)
	Audit(ctx context.Context, pen string) (penZone string, resp *agent.DashboardAuditResp, err error)
	BillingRenew(ctx context.Context, pen string) (penZone string, resp *agent.DashboardRedirectURLResp, err error)
	PenDelete(ctx context.Context, pen, confirm string) (penZone string, resp *agent.DashboardRedirectURLResp, err error)
	CreateSubPen(ctx context.Context, pen string, req agent.DashboardSubPenCreateReq) (penZone string, resp *agent.DashboardSubPenResp, err error)
	UpdateSubPen(ctx context.Context, pen string, req agent.DashboardSubPenUpdateReq) (penZone string, resp *agent.DashboardSubPenResp, err error)
	DeleteSubPen(ctx context.Context, pen string, req agent.DashboardSubPenDeleteReq) (penZone string, resp *agent.DashboardSubPenMutationResp, err error)
	AddSubPenMember(ctx context.Context, pen string, req agent.DashboardSubPenAddMemberReq) (penZone string, resp *agent.DashboardSubPenResp, err error)
	RemoveSubPenMember(ctx context.Context, pen string, req agent.DashboardSubPenRemoveMemberReq) (penZone string, resp *agent.DashboardSubPenMutationResp, err error)
	SetSubPenMemberRole(ctx context.Context, pen string, req agent.DashboardSubPenSetRoleReq) (penZone string, resp *agent.DashboardSubPenResp, err error)
}

type desktopPenViewService struct {
	configBase func() string
	callRPC    func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
}

func newDefaultPenViewService() penViewService {
	return &desktopPenViewService{
		configBase: state.ConfigBase,
		callRPC:    agent.CallPenLockRPC,
	}
}

func (s *desktopPenViewService) base() string {
	if s != nil && s.configBase != nil {
		return s.configBase()
	}
	return state.ConfigBase()
}

func (s *desktopPenViewService) rpc() func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
	if s != nil && s.callRPC != nil {
		return s.callRPC
	}
	return agent.CallPenLockRPC
}

func resolvePenViewQuery(rawPen string) (string, error) {
	q := strings.TrimSpace(rawPen)
	if q == "" {
		q = strings.TrimSpace(os.Getenv("HOGMAN_PEN"))
	}
	if q == "" {
		return "", nil
	}
	if mayContainSecretArg(q) {
		return "", usageErrorf("invalid pen name %q: must be a DNS name or short pen label (letters, digits, dashes, dots)", "[redacted]")
	}
	clean, err := link.ValidatePenQuery(q)
	if err != nil {
		return "", usageErrorf("%v", err)
	}
	return clean, nil
}

func (s *desktopPenViewService) resolvePen(rawPen string) (dir string, cfg *state.AgentConfig, err error) {
	q, err := resolvePenViewQuery(rawPen)
	if err != nil {
		return "", nil, err
	}
	base := s.base()
	pens := state.LoadInstalledPenConfigs(base)
	if len(pens) == 0 {
		return "", nil, errorf("this computer hasn't joined any pens yet (run '%s join' first)", cliBinaryName())
	}
	allZones := make([]string, len(pens))
	for i, p := range pens {
		allZones[i] = p.Zone
	}
	sort.Strings(allZones)

	if q == "" {
		if len(pens) == 1 {
			return filepath.Join(base, pens[0].Zone), pens[0], nil
		}
		return "", nil, errorf("multiple pens installed (%s); pass --pen <pen> or set HOGMAN_PEN", strings.Join(allZones, ", "))
	}

	var matches []*state.AgentConfig
	for _, p := range pens {
		if link.PenMatchesQuery(p.Zone, p.LoginServer, q) {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		return "", nil, errorf("no installed pen matches %q (installed: %s)", q, strings.Join(allZones, ", "))
	}
	if len(matches) > 1 {
		names := make([]string, len(matches))
		for i, p := range matches {
			names[i] = p.Zone
		}
		sort.Strings(names)
		return "", nil, errorf("%q matches multiple pens (%s); pass the full zone", q, strings.Join(names, ", "))
	}
	return filepath.Join(base, matches[0].Zone), matches[0], nil
}

func wrapPenViewError(err error) error {
	if err == nil {
		return nil
	}
	var ue *clierr.UsageError
	if errors.As(err, &ue) {
		return err
	}
	var userErr *clierr.UserError
	if errors.As(err, &userErr) {
		return err
	}
	return clierr.WrapErrorf(err, "%v", err)
}

func (s *desktopPenViewService) callPenRPC(ctx context.Context, pen, method, rpcPath string, timeout time.Duration, in, out any) (string, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rctx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		rctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := s.rpc()(rctx, dir, cfg, method, rpcPath, in, out); err != nil {
		return "", wrapPenViewError(err)
	}
	return cfg.Zone, nil
}

func (s *desktopPenViewService) Overview(ctx context.Context, pen string) (*agent.DashboardOverviewDTO, error) {
	var dto agent.DashboardOverviewDTO
	if _, err := s.callPenRPC(ctx, pen, http.MethodGet, "/pen-lock/dashboard/overview", penViewRPCTimeout, nil, &dto); err != nil {
		return nil, err
	}
	return &dto, nil
}

func (s *desktopPenViewService) AddDevice(ctx context.Context, pen string) (string, *agent.DashboardAddDeviceResp, error) {
	var resp agent.DashboardAddDeviceResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/add-device", penViewRPCTimeout, nil, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) RejectNode(ctx context.Context, pen string, req agent.DashboardRejectNodeReq) (string, *agent.DashboardRejectNodeResp, error) {
	var resp agent.DashboardRejectNodeResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/reject-node", 30*time.Second, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) RemoveDevice(ctx context.Context, pen string, deviceID int64) (string, *agent.DashboardRemoveDeviceResp, error) {
	var resp agent.DashboardRemoveDeviceResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/remove-device", 30*time.Second, agent.DashboardRemoveDeviceReq{
		DeviceID: deviceID,
	}, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) RenameSite(ctx context.Context, pen, siteName, note string) (string, *agent.DashboardRenameSiteResp, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return "", nil, err
	}
	shortName, err := normalizeSiteShortNameForPen(siteName, cfg.Zone)
	if err != nil {
		return "", nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rctx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		rctx, cancel = context.WithTimeout(ctx, penViewRPCTimeout)
		defer cancel()
	}
	var resp agent.DashboardRenameSiteResp
	if err := s.rpc()(rctx, dir, cfg, http.MethodPost, "/pen-lock/dashboard/rename-site", agent.DashboardRenameSiteReq{
		ShortName: shortName,
		Note:      note,
	}, &resp); err != nil {
		return "", nil, wrapPenViewError(err)
	}
	return cfg.Zone, &resp, nil
}

func (s *desktopPenViewService) RemoveSite(ctx context.Context, pen string, req agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
	var resp agent.DashboardRemoveSiteResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/remove-site", 30*time.Second, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) Audit(ctx context.Context, pen string) (string, *agent.DashboardAuditResp, error) {
	var resp agent.DashboardAuditResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodGet, "/pen-lock/dashboard/audit", penViewRPCTimeout, nil, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) BillingRenew(ctx context.Context, pen string) (string, *agent.DashboardRedirectURLResp, error) {
	var resp agent.DashboardRedirectURLResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/billing/renew", penViewRPCTimeout, nil, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) PenDelete(ctx context.Context, pen, confirm string) (string, *agent.DashboardRedirectURLResp, error) {
	var resp agent.DashboardRedirectURLResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/pen/delete", penViewRPCTimeout, agent.DashboardPenDeleteReq{
		Confirm: confirm,
	}, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) CreateSubPen(ctx context.Context, pen string, req agent.DashboardSubPenCreateReq) (string, *agent.DashboardSubPenResp, error) {
	var resp agent.DashboardSubPenResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/subpens/create", 30*time.Second, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) UpdateSubPen(ctx context.Context, pen string, req agent.DashboardSubPenUpdateReq) (string, *agent.DashboardSubPenResp, error) {
	var resp agent.DashboardSubPenResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/subpens/update", penViewRPCTimeout, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) DeleteSubPen(ctx context.Context, pen string, req agent.DashboardSubPenDeleteReq) (string, *agent.DashboardSubPenMutationResp, error) {
	var resp agent.DashboardSubPenMutationResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/subpens/delete", 30*time.Second, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) AddSubPenMember(ctx context.Context, pen string, req agent.DashboardSubPenAddMemberReq) (string, *agent.DashboardSubPenResp, error) {
	var resp agent.DashboardSubPenResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/subpens/add-member", 30*time.Second, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) RemoveSubPenMember(ctx context.Context, pen string, req agent.DashboardSubPenRemoveMemberReq) (string, *agent.DashboardSubPenMutationResp, error) {
	var resp agent.DashboardSubPenMutationResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/subpens/remove-member", 30*time.Second, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

func (s *desktopPenViewService) SetSubPenMemberRole(ctx context.Context, pen string, req agent.DashboardSubPenSetRoleReq) (string, *agent.DashboardSubPenResp, error) {
	var resp agent.DashboardSubPenResp
	zone, err := s.callPenRPC(ctx, pen, http.MethodPost, "/pen-lock/dashboard/subpens/set-role", penViewRPCTimeout, req, &resp)
	if err != nil {
		return "", nil, err
	}
	return zone, &resp, nil
}

// ------------------------------------------------------ metadata-only JSON --

type cliPenViewMeJSON struct {
	Handle         string `json:"handle"`
	MemberUID      string `json:"member_uid,omitempty"`
	Role           string `json:"role"`
	IsAdmin        bool   `json:"is_admin"`
	IsOwner        bool   `json:"is_owner"`
	CanSignPenLock bool   `json:"can_sign_penlock"`
}

type cliMemberItemJSON struct {
	Handle      string `json:"handle"`
	UID         string `json:"uid,omitempty"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	DeviceCount int    `json:"device_count"`
	IsSelf      bool   `json:"is_self"`
}

type cliMembersOutputJSON struct {
	Pen            string              `json:"pen"`
	Me             cliPenViewMeJSON    `json:"me"`
	PenLockEnabled bool                `json:"pen_lock_enabled"`
	Members        []cliMemberItemJSON `json:"members"`
	Restricted     bool                `json:"restricted,omitempty"`
}

type cliDeviceItemJSON struct {
	ID           int64  `json:"id,omitempty"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Owner        string `json:"owner"`
	Online       bool   `json:"online"`
	Status       string `json:"status"`
	Approval     string `json:"approval"`
	Approved     bool   `json:"approved"`
	NodeKey      string `json:"node_key,omitempty"`
	LastSeen     string `json:"last_seen,omitempty"`
	IsThisDevice bool   `json:"is_this_device,omitempty"`
}

type cliServerItemJSON struct {
	ID                int64  `json:"id,omitempty"`
	Name              string `json:"name"`
	DeviceName        string `json:"device_name,omitempty"`
	Kind              string `json:"kind"`
	SharesOnly        bool   `json:"shares_only,omitempty"`
	Owner             string `json:"owner"`
	Online            bool   `json:"online"`
	Status            string `json:"status"`
	Approval          string `json:"approval"`
	Approved          bool   `json:"approved"`
	NeedsSiteApproval bool   `json:"needs_site_approval,omitempty"`
	ConsoleFQDN       string `json:"console_fqdn,omitempty"`
	NodeKey           string `json:"node_key,omitempty"`
	LastSeen          string `json:"last_seen,omitempty"`
}

type cliDevicesOutputJSON struct {
	Pen            string              `json:"pen"`
	Me             cliPenViewMeJSON    `json:"me"`
	PenLockEnabled bool                `json:"pen_lock_enabled"`
	Devices        []cliDeviceItemJSON `json:"devices"`
	Servers        []cliServerItemJSON `json:"servers"`
}

type cliPendingDeviceJSON struct {
	Kind                string `json:"kind"`
	Name                string `json:"name"`
	Owner               string `json:"owner"`
	MemberUID           string `json:"member_uid,omitempty"`
	KnownMember         bool   `json:"known_member"`
	DeviceID            int64  `json:"device_id,omitempty"`
	SASCode             string `json:"sas_code"`
	SASWords            string `json:"sas_words,omitempty"`
	NodeKey             string `json:"node_key"`
	ConsoleFQDN         string `json:"console_fqdn,omitempty"`
	ConsoleSiteSASCode  string `json:"console_site_sas_code,omitempty"`
	ConsoleSiteSASWords string `json:"console_site_sas_words,omitempty"`
	ApproveHint         string `json:"approve_hint,omitempty"`
}

type cliPendingSiteJSON struct {
	Kind         string `json:"kind"`
	FQDN         string `json:"fqdn"`
	Server       string `json:"server,omitempty"`
	Owner        string `json:"owner"`
	SiteSASCode  string `json:"site_sas_code"`
	SiteSASWords string `json:"site_sas_words,omitempty"`
	NodeKey      string `json:"node_key"`
	ApproveHint  string `json:"approve_hint,omitempty"`
}

type cliPendingPortShareJSON struct {
	Name              string   `json:"name"`
	SubPen            string   `json:"subpen,omitempty"`
	Proto             string   `json:"proto"`
	Ports             []uint16 `json:"ports"`
	Server            string   `json:"server,omitempty"`
	Owner             string   `json:"owner,omitempty"`
	PortShareSASCode  string   `json:"port_share_sas_code,omitempty"`
	PortShareSASWords string   `json:"port_share_sas_words,omitempty"`
	ApproveHint       string   `json:"approve_hint,omitempty"`
}

type cliPendingOutputJSON struct {
	Pen            string                    `json:"pen"`
	Me             cliPenViewMeJSON          `json:"me"`
	PenLockEnabled bool                      `json:"pen_lock_enabled"`
	PendingCount   int                       `json:"pending_count"`
	Devices        []cliPendingDeviceJSON    `json:"devices"`
	Sites          []cliPendingSiteJSON      `json:"sites"`
	PortShares     []cliPendingPortShareJSON `json:"port_shares,omitempty"`
}

// ------------------------------------------------------------ view runner --

type penViewRunner struct {
	ui  *ui.UI
	svc penViewService
}

func newPenViewRunner(u *ui.UI, svc penViewService) *penViewRunner {
	if u == nil {
		u = ui.Default()
	}
	if svc == nil {
		svc = newDefaultPenViewService()
	}
	return &penViewRunner{ui: u, svc: svc}
}

func meViewFromDTO(me agent.DashboardMeDTO) cliPenViewMeJSON {
	return cliPenViewMeJSON{
		Handle:         strings.TrimSpace(me.Handle),
		MemberUID:      strings.TrimSpace(me.MemberUID),
		Role:           strings.TrimSpace(me.Role),
		IsAdmin:        me.IsAdmin,
		IsOwner:        me.IsOwner,
		CanSignPenLock: me.CanSignPenLock,
	}
}

func penLockEnabledLabel(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

func shortPenArg(pen agent.DashboardPenDTO) string {
	if s := strings.TrimSpace(pen.ShortName); s != "" {
		return s
	}
	if s := link.ShortPenLabel(pen.Zone); s != "" {
		return s
	}
	return strings.TrimSpace(pen.Zone)
}

func canonicalNodeKeyHex(nodeKey, pubHex string) string {
	if h := strings.ToLower(strings.TrimSpace(pubHex)); h != "" {
		return h
	}
	k := strings.ToLower(strings.TrimSpace(nodeKey))
	k = strings.TrimPrefix(k, "nodekey:")
	return k
}

func formatOnlineStatus(online bool) string {
	if online {
		return "online"
	}
	return "offline"
}

func formatApprovalLabel(penLockEnabled, approved bool) string {
	if !penLockEnabled {
		return "approved"
	}
	if approved {
		return "verified"
	}
	return "pending"
}

func roleSortRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case penlock.RoleOwner:
		return 0
	case penlock.RoleAdmin:
		return 1
	case penlock.RoleMember:
		return 2
	default:
		return 3
	}
}

func formatDeviceID(id int64) string {
	if id <= 0 {
		return "-"
	}
	return strconv.FormatInt(id, 10)
}

func renderAlignedTable(u *ui.UI, indent string, headers []string, rows [][]string) {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, indent+strings.Join(headers, "\t"))
	for _, row := range rows {
		_, _ = fmt.Fprintln(tw, indent+strings.Join(row, "\t"))
	}
	_ = tw.Flush()
	text := strings.TrimSuffix(buf.String(), "\n")
	if text == "" {
		return
	}
	for _, line := range strings.Split(text, "\n") {
		u.Say("%s", strings.TrimRight(line, " "))
	}
}

func (r *penViewRunner) fetchOverview(ctx context.Context, rawPen string, asJSON bool, spinLabel string) (*agent.DashboardOverviewDTO, error) {
	qPen, err := resolvePenViewQuery(rawPen)
	if err != nil {
		return nil, err
	}
	var sp *ui.Spinner
	if !asJSON {
		sp = r.ui.Spin("%s", spinLabel)
	}
	ov, err := r.svc.Overview(ctx, qPen)
	sp.Stop()
	if err != nil {
		return nil, wrapPenViewError(err)
	}
	if ov == nil {
		return nil, errorf("no pen state returned by agent")
	}
	return ov, nil
}

// ---------------------------------------------------------- hogman members --

func (r *penViewRunner) runMembers(ctx context.Context, pen string, asJSON bool) error {
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading pen members")
	if err != nil {
		return err
	}

	me := meViewFromDTO(ov.Me)
	members := make([]cliMemberItemJSON, 0, len(ov.Members))
	for _, m := range ov.Members {
		members = append(members, cliMemberItemJSON{
			Handle:      strings.TrimSpace(m.Handle),
			UID:         strings.TrimSpace(m.UID),
			Role:        strings.TrimSpace(m.Role),
			Status:      strings.TrimSpace(m.Status),
			DeviceCount: m.DeviceCount,
			IsSelf:      m.IsSelf,
		})
	}
	slices.SortFunc(members, func(a, b cliMemberItemJSON) int {
		if ra, rb := roleSortRank(a.Role), roleSortRank(b.Role); ra != rb {
			return cmp.Compare(ra, rb)
		}
		return strings.Compare(strings.ToLower(a.Handle), strings.ToLower(b.Handle))
	})

	restricted := !ov.Me.IsAdmin && len(members) == 0
	out := cliMembersOutputJSON{
		Pen:            ov.Pen.Zone,
		Me:             me,
		PenLockEnabled: ov.Pen.PenLockEnabled,
		Members:        members,
		Restricted:     restricted,
	}
	if asJSON {
		return r.ui.WriteJSON(out)
	}

	r.ui.Say("Pen: %s (Pen Lock: %s)", orDash(out.Pen), penLockEnabledLabel(out.PenLockEnabled))
	if out.Restricted {
		if me.Handle != "" {
			if me.Role != "" {
				r.ui.Say("You: %s (%s)", me.Handle, me.Role)
			} else {
				r.ui.Say("You: %s", me.Handle)
			}
		}
		r.ui.Say("")
		r.ui.Say("Full member list requires admin or owner permissions on this pen.")
		return nil
	}
	if len(out.Members) == 0 {
		if me.Handle != "" {
			if me.Role != "" {
				r.ui.Say("You: %s (%s)", me.Handle, me.Role)
			} else {
				r.ui.Say("You: %s", me.Handle)
			}
		}
		r.ui.Say("")
		r.ui.Say("No members found on %s.", orDash(out.Pen))
		return nil
	}

	r.ui.Say("")
	rows := make([][]string, 0, len(out.Members))
	for _, m := range out.Members {
		handle := orDash(m.Handle)
		if m.IsSelf && m.Handle != "" {
			handle += " (you)"
		}
		rows = append(rows, []string{
			handle,
			orDash(m.Role),
			orDash(m.Status),
			strconv.Itoa(m.DeviceCount),
		})
	}
	renderAlignedTable(r.ui, "", []string{"HANDLE", "ROLE", "STATUS", "DEVICES"}, rows)
	return nil
}

// ---------------------------------------------------------- hogman devices --

func (r *penViewRunner) runDevices(ctx context.Context, pen string, asJSON bool) error {
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Loading pen devices")
	if err != nil {
		return err
	}

	me := meViewFromDTO(ov.Me)
	seenID := make(map[int64]bool)
	seenKey := make(map[string]bool)
	markSeen := func(id int64, nodeKey, pubHex string) bool {
		nk := canonicalNodeKeyHex(nodeKey, pubHex)
		if (id > 0 && seenID[id]) || (nk != "" && seenKey[nk]) {
			return false
		}
		if id > 0 {
			seenID[id] = true
		}
		if nk != "" {
			seenKey[nk] = true
		}
		return true
	}

	devices := make([]cliDeviceItemJSON, 0, len(ov.Devices))
	for _, d := range ov.Devices {
		if !markSeen(d.ID, d.NodeKey, "") {
			continue
		}
		kind := strings.TrimSpace(d.Kind)
		if kind == "" {
			kind = penlock.KindPersonal
		}
		devices = append(devices, cliDeviceItemJSON{
			ID:           d.ID,
			Name:         orDash(strings.TrimSpace(d.Name)),
			Kind:         kind,
			Owner:        strings.TrimSpace(d.Member),
			Online:       d.Online,
			Status:       formatOnlineStatus(d.Online),
			Approval:     formatApprovalLabel(ov.Pen.PenLockEnabled, d.Approved),
			Approved:     d.Approved,
			NodeKey:      strings.TrimSpace(d.NodeKey),
			LastSeen:     strings.TrimSpace(d.LastSeen),
			IsThisDevice: d.IsThisDevice,
		})
	}

	servers := make([]cliServerItemJSON, 0, len(ov.Machines))
	for _, m := range ov.Machines {
		var devID int64
		if m.RemoveDeviceID != nil && *m.RemoveDeviceID > 0 {
			devID = *m.RemoveDeviceID
		}
		if !markSeen(devID, m.NodeKey, m.NodePubKeyHex) {
			continue
		}
		name := strings.TrimSpace(m.DisplayName)
		if name == "" {
			name = strings.TrimSpace(m.DeviceName)
		}
		if name == "" {
			name = strings.TrimSpace(m.ShortName)
		}
		servers = append(servers, cliServerItemJSON{
			ID:                devID,
			Name:              orDash(name),
			DeviceName:        strings.TrimSpace(m.DeviceName),
			Kind:              penlock.KindServer,
			SharesOnly:        m.SharesOnly,
			Owner:             strings.TrimSpace(m.Member),
			Online:            m.Online,
			Status:            formatOnlineStatus(m.Online),
			Approval:          formatApprovalLabel(ov.Pen.PenLockEnabled, m.Approved && !m.NeedsSiteApproval),
			Approved:          m.Approved && !m.NeedsSiteApproval,
			NeedsSiteApproval: m.NeedsSiteApproval,
			ConsoleFQDN:       strings.TrimSpace(m.ConsoleFQDN),
			NodeKey:           strings.TrimSpace(m.NodeKey),
			LastSeen:          strings.TrimSpace(m.LastSeen),
		})
	}

	// Include any pending devices/servers not already present in Devices/Machines.
	for _, p := range ov.PendingApprovals {
		if !markSeen(p.DeviceID, p.NodeKey, p.NodePubKeyHex) {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(p.Kind))
		if kind == penlock.KindServer {
			servers = append(servers, cliServerItemJSON{
				ID:          p.DeviceID,
				Name:        orDash(strings.TrimSpace(p.DeviceName)),
				DeviceName:  strings.TrimSpace(p.DeviceName),
				Kind:        penlock.KindServer,
				Owner:       strings.TrimSpace(p.Handle),
				Online:      false,
				Status:      "offline",
				Approval:    "pending",
				Approved:    false,
				ConsoleFQDN: strings.TrimSpace(p.ConsoleFQDN),
				NodeKey:     strings.TrimSpace(p.NodeKey),
			})
		} else {
			devices = append(devices, cliDeviceItemJSON{
				ID:       p.DeviceID,
				Name:     orDash(strings.TrimSpace(p.DeviceName)),
				Kind:     penlock.KindPersonal,
				Owner:    strings.TrimSpace(p.Handle),
				Online:   false,
				Status:   "offline",
				Approval: "pending",
				Approved: false,
				NodeKey:  strings.TrimSpace(p.NodeKey),
			})
		}
	}

	slices.SortFunc(devices, func(a, b cliDeviceItemJSON) int {
		if a.IsThisDevice != b.IsThisDevice {
			if a.IsThisDevice {
				return -1
			}
			return 1
		}
		if c := strings.Compare(strings.ToLower(a.Owner), strings.ToLower(b.Owner)); c != 0 {
			return c
		}
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	slices.SortFunc(servers, func(a, b cliServerItemJSON) int {
		if a.SharesOnly != b.SharesOnly {
			if !a.SharesOnly {
				return -1
			}
			return 1
		}
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		if c := strings.Compare(strings.ToLower(a.Owner), strings.ToLower(b.Owner)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	out := cliDevicesOutputJSON{
		Pen:            ov.Pen.Zone,
		Me:             me,
		PenLockEnabled: ov.Pen.PenLockEnabled,
		Devices:        devices,
		Servers:        servers,
	}
	if asJSON {
		return r.ui.WriteJSON(out)
	}

	r.ui.Say("Pen: %s (Pen Lock: %s)", orDash(out.Pen), penLockEnabledLabel(out.PenLockEnabled))
	if len(out.Devices) == 0 && len(out.Servers) == 0 {
		r.ui.Say("")
		r.ui.Say("No devices found on %s.", orDash(out.Pen))
		return nil
	}

	r.ui.Say("")
	rows := make([][]string, 0, len(out.Devices)+len(out.Servers))
	for _, d := range out.Devices {
		name := d.Name
		if d.IsThisDevice {
			name += " (this)"
		}
		rows = append(rows, []string{
			name,
			orDash(d.Kind),
			orDash(d.Owner),
			d.Status,
			d.Approval,
			formatDeviceID(d.ID),
		})
	}
	for _, s := range out.Servers {
		kind := "server"
		if s.SharesOnly {
			kind = "server (shares-only)"
		}
		rows = append(rows, []string{
			s.Name,
			kind,
			orDash(s.Owner),
			s.Status,
			s.Approval,
			formatDeviceID(s.ID),
		})
	}
	renderAlignedTable(r.ui, "", []string{"NAME", "KIND", "OWNER", "STATUS", "APPROVAL", "ID"}, rows)
	return nil
}

// ---------------------------------------------------------- hogman pending --

func (r *penViewRunner) runPending(ctx context.Context, pen string, asJSON bool) error {
	ov, err := r.fetchOverview(ctx, pen, asJSON, "Checking pending approvals")
	if err != nil {
		return err
	}

	bin := cliBinaryName()
	shortPen := shortPenArg(ov.Pen)
	me := meViewFromDTO(ov.Me)
	canApproveOwner := ov.Me.IsOwner || ov.Me.CanSignPenLock

	// Map normalized server node keys to display names for enriching pending sites.
	serverNameByKey := make(map[string]string, len(ov.Machines))
	for _, m := range ov.Machines {
		name := strings.TrimSpace(m.DisplayName)
		if name == "" {
			name = strings.TrimSpace(m.DeviceName)
		}
		if k := canonicalNodeKeyHex(m.NodeKey, m.NodePubKeyHex); k != "" && name != "" {
			serverNameByKey[k] = name
		}
	}

	devices := make([]cliPendingDeviceJSON, 0, len(ov.PendingApprovals))
	for _, p := range ov.PendingApprovals {
		kind := strings.TrimSpace(p.Kind)
		if kind == "" {
			kind = penlock.KindPersonal
		}
		nodeKey := strings.TrimSpace(p.NodeKey)
		if nodeKey == "" {
			nodeKey = strings.TrimSpace(p.NodePubKeyHex)
		}
		targetArg := nodeKey
		if targetArg == "" {
			targetArg = strings.TrimSpace(p.DeviceName)
		}
		hint := ""
		if canApproveOwner && shortPen != "" && targetArg != "" {
			hint = fmt.Sprintf("%s devices approve --pen %s %s", bin, shortPen, targetArg)
		}
		devices = append(devices, cliPendingDeviceJSON{
			Kind:                kind,
			Name:                orDash(strings.TrimSpace(p.DeviceName)),
			Owner:               strings.TrimSpace(p.Handle),
			MemberUID:           strings.TrimSpace(p.MemberUID),
			KnownMember:         p.KnownMember,
			DeviceID:            p.DeviceID,
			SASCode:             strings.TrimSpace(p.SASCode),
			SASWords:            strings.TrimSpace(p.SASWords),
			NodeKey:             nodeKey,
			ConsoleFQDN:         strings.TrimSpace(p.ConsoleFQDN),
			ConsoleSiteSASCode:  strings.TrimSpace(p.ConsoleSiteSASCode),
			ConsoleSiteSASWords: strings.TrimSpace(p.ConsoleSiteSASWords),
			ApproveHint:         hint,
		})
	}

	sites := make([]cliPendingSiteJSON, 0)
	seenSiteFQDN := make(map[string]bool)
	addPendingSite := func(kind, fqdn, server, owner, sasCode, sasWords, nodeKey string) {
		normFQDN := strings.ToLower(strings.TrimSpace(fqdn))
		if normFQDN == "" || seenSiteFQDN[normFQDN] {
			return
		}
		seenSiteFQDN[normFQDN] = true
		nk := strings.TrimSpace(nodeKey)
		hint := ""
		canApproveSite := canApproveOwner || (owner != "" && me.Handle != "" && strings.EqualFold(owner, me.Handle))
		if canApproveSite && shortPen != "" && nk != "" {
			hint = fmt.Sprintf("%s sites approve --pen %s %s %s", bin, shortPen, normFQDN, nk)
		}
		sites = append(sites, cliPendingSiteJSON{
			Kind:         kind,
			FQDN:         normFQDN,
			Server:       strings.TrimSpace(server),
			Owner:        strings.TrimSpace(owner),
			SiteSASCode:  strings.TrimSpace(sasCode),
			SiteSASWords: strings.TrimSpace(sasWords),
			NodeKey:      nk,
			ApproveHint:  hint,
		})
	}

	for _, m := range ov.Machines {
		if !m.NeedsSiteApproval {
			continue
		}
		srvName := strings.TrimSpace(m.DisplayName)
		if srvName == "" {
			srvName = strings.TrimSpace(m.DeviceName)
		}
		nk := strings.TrimSpace(m.NodeKey)
		if nk == "" {
			nk = strings.TrimSpace(m.NodePubKeyHex)
		}
		addPendingSite("console", m.ConsoleFQDN, srvName, m.Member, m.SiteSASCode, m.SiteSASWords, nk)
	}
	for _, s := range ov.Sites {
		if !s.NeedsSiteApproval {
			continue
		}
		srvName := serverNameByKey[canonicalNodeKeyHex(s.ServerNodeKey, "")]
		addPendingSite("site", s.FQDN, srvName, s.Member, s.SiteSASCode, s.SiteSASWords, s.ServerNodeKey)
	}
	slices.SortFunc(sites, func(a, b cliPendingSiteJSON) int {
		return strings.Compare(a.FQDN, b.FQDN)
	})

	var pendingPortShares []cliPendingPortShareJSON
	for _, ps := range ov.PortShares {
		if !ps.NeedsApproval {
			continue
		}
		sasCode := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.PortShareSASCode))
		sasWords := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.PortShareSASWords))
		hint := ""
		if canApproveOwner && shortPen != "" {
			hint = fmt.Sprintf("%s lock approve-port-share %s", bin, ps.Name)
			if ps.SubPen != "" {
				hint += " --subpen " + ps.SubPen
			}
			// Never embed the untrusted control-derived sasCode in ApproveHint;
			// require the owner to copy the 6-digit SAS shown on the hosting server.
			hint += " --sas <6-digit-code> --pen " + shortPen
		}
		pendingPortShares = append(pendingPortShares, cliPendingPortShareJSON{
			Name:              ps.Name,
			SubPen:            ps.SubPen,
			Proto:             ps.Proto,
			Ports:             ps.Ports,
			Server:            penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.DeviceName)),
			Owner:             penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.Member)),
			PortShareSASCode:  sasCode,
			PortShareSASWords: sasWords,
			ApproveHint:       hint,
		})
	}

	out := cliPendingOutputJSON{
		Pen:            ov.Pen.Zone,
		Me:             me,
		PenLockEnabled: ov.Pen.PenLockEnabled,
		PendingCount:   len(devices) + len(sites) + len(pendingPortShares),
		Devices:        devices,
		Sites:          sites,
		PortShares:     pendingPortShares,
	}
	if asJSON {
		return r.ui.WriteJSON(out)
	}

	if out.PendingCount == 0 {
		r.ui.Say("No pending approvals on %s.", orDash(out.Pen))
		return nil
	}

	r.ui.Say("Pen: %s (Pen Lock: %s)", orDash(out.Pen), penLockEnabledLabel(out.PenLockEnabled))
	if len(out.Devices) > 0 {
		r.ui.Say("")
		r.ui.Say("Pending devices (%d):", len(out.Devices))
		rows := make([][]string, 0, len(out.Devices))
		for _, d := range out.Devices {
			rows = append(rows, []string{
				orDash(d.Kind),
				d.Name,
				orDash(d.Owner),
				orDash(d.SASCode),
				orDash(d.NodeKey),
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"KIND", "NAME", "OWNER", "SAS", "NODE KEY"}, rows)
		for _, d := range out.Devices {
			if d.ConsoleFQDN != "" {
				r.ui.Say("  Paired console for %s: %s (site SAS: %s)", d.Name, d.ConsoleFQDN, orDash(d.ConsoleSiteSASCode))
			}
		}
	}

	if len(out.Sites) > 0 {
		r.ui.Say("")
		r.ui.Say("Pending sites (%d):", len(out.Sites))
		rows := make([][]string, 0, len(out.Sites))
		for _, s := range out.Sites {
			rows = append(rows, []string{
				orDash(s.Kind),
				s.FQDN,
				orDash(s.Server),
				orDash(s.Owner),
				orDash(s.SiteSASCode),
				orDash(s.NodeKey),
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"KIND", "FQDN", "SERVER", "OWNER", "SAS", "NODE KEY"}, rows)
	}

	if len(out.PortShares) > 0 {
		r.ui.Say("")
		r.ui.Say("Pending port shares (%d):", len(out.PortShares))
		rows := make([][]string, 0, len(out.PortShares))
		for _, ps := range out.PortShares {
			scope := "pen"
			if ps.SubPen != "" {
				scope = ps.SubPen
			}
			rows = append(rows, []string{
				ps.Name,
				scope,
				portshare.FormatTargetSpec(ps.Proto, ps.Ports),
				orDash(ps.Server),
				orDash(ps.Owner),
				orDash(ps.PortShareSASCode),
			})
		}
		renderAlignedTable(r.ui, "  ", []string{"NAME", "SCOPE", "TARGET", "SERVER", "OWNER", "SAS"}, rows)
		for _, ps := range out.PortShares {
			if ps.PortShareSASCode != "" {
				if ps.PortShareSASWords != "" {
					r.ui.Say("  %s (port share SAS: %s / %s)", ps.Name, ps.PortShareSASCode, ps.PortShareSASWords)
				} else {
					r.ui.Say("  %s (port share SAS: %s)", ps.Name, ps.PortShareSASCode)
				}
			}
		}
	}

	// Print actionable approval hints matched to the caller's role & signing key.
	var hints []string
	for _, d := range out.Devices {
		if d.ApproveHint != "" {
			hints = append(hints, d.ApproveHint)
		}
	}
	for _, s := range out.Sites {
		if s.ApproveHint != "" {
			hints = append(hints, s.ApproveHint)
		}
	}
	for _, ps := range out.PortShares {
		if ps.ApproveHint != "" {
			hints = append(hints, ps.ApproveHint)
		}
	}

	r.ui.Say("")
	switch {
	case ov.Me.CanSignPenLock && len(hints) > 0:
		r.ui.Say("To approve (compare the 6-digit SAS code on the other device first):")
		for _, h := range hints {
			r.ui.Say("  %s", h)
		}
	case ov.Me.IsOwner && len(hints) > 0:
		r.ui.Say("This device does not hold a Pen Lock owner signing key. Run from an owner signing device (compare the 6-digit SAS code first):")
		for _, h := range hints {
			r.ui.Say("  %s", h)
		}
	case len(hints) > 0:
		r.ui.Say("To approve your pending site(s) (compare the 6-digit SAS code first):")
		for _, h := range hints {
			r.ui.Say("  %s", h)
		}
		if len(out.Devices) > 0 {
			r.ui.Say("A pen owner must approve pending devices from an owner signing device.")
		}
	default:
		r.ui.Say("A pen owner must approve these items from an owner signing device.")
	}
	return nil
}

// ------------------------------------------------------ top-level commands --

func newPendingCmd(h cliHandlers, u *ui.UI) *cobra.Command {
	r := newPenViewRunner(u, h.penView)
	var (
		pen    string
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "pending",
		Short: "List pending devices and sites waiting for Pen Lock approval",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runPending(cmdContext(cmd), pen, asJSON)
		},
	}
	cmd.Flags().StringVar(&pen, "pen", "", "which pen to inspect (short name or full zone; or set HOGMAN_PEN)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output pending approvals as JSON")
	return cmd
}
