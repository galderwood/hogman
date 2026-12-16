package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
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

const tunnelRPCTimeout = 30 * time.Second

// tunnelService talks to the running pen agent's local IPC endpoints
// (/pen-lock/tunnels/*) to start, list, and stop game port-share tunnels.
type tunnelService interface {
	Start(ctx context.Context, pen string, req agent.TunnelStartReq) (penZone string, info *agent.TunnelInfoDTO, err error)
	List(ctx context.Context, pen string) ([]cliTunnelListItem, error)
	Stop(ctx context.Context, pen string, req agent.TunnelStopReq) (penZone string, resp *agent.TunnelStopResp, err error)
}

type cliTunnelListItem struct {
	Pen string `json:"pen"`
	agent.TunnelInfoDTO
}

type desktopTunnelService struct {
	configBase func() string
	callRPC    func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
}

func newDefaultTunnelService() tunnelService {
	return &desktopTunnelService{
		configBase: state.ConfigBase,
		callRPC:    agent.CallPenLockRPC,
	}
}

func (s *desktopTunnelService) base() string {
	if s != nil && s.configBase != nil {
		return s.configBase()
	}
	return state.ConfigBase()
}

func (s *desktopTunnelService) rpc() func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
	if s != nil && s.callRPC != nil {
		return s.callRPC
	}
	return agent.CallPenLockRPC
}

func (s *desktopTunnelService) resolvePen(rawPen string) (dir string, cfg *state.AgentConfig, err error) {
	pv := &desktopPenViewService{configBase: s.base, callRPC: s.rpc()}
	return pv.resolvePen(rawPen)
}

func (s *desktopTunnelService) Start(ctx context.Context, pen string, req agent.TunnelStartReq) (string, *agent.TunnelInfoDTO, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return "", nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithTimeout(ctx, tunnelRPCTimeout)
	defer cancel()
	var info agent.TunnelInfoDTO
	if err := s.rpc()(rctx, dir, cfg, http.MethodPost, "/pen-lock/tunnels/start", req, &info); err != nil {
		return "", nil, wrapTunnelError(err)
	}
	return cfg.Zone, &info, nil
}

func (s *desktopTunnelService) List(ctx context.Context, pen string) ([]cliTunnelListItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	q, err := resolvePenViewQuery(pen)
	if err != nil {
		return nil, err
	}
	if q != "" {
		dir, cfg, err := s.resolvePen(q)
		if err != nil {
			return nil, err
		}
		rctx, cancel := context.WithTimeout(ctx, tunnelRPCTimeout)
		defer cancel()
		var resp agent.TunnelsListResp
		if err := s.rpc()(rctx, dir, cfg, http.MethodGet, "/pen-lock/tunnels", nil, &resp); err != nil {
			return nil, wrapTunnelError(err)
		}
		items := make([]cliTunnelListItem, 0, len(resp.Tunnels))
		for _, t := range resp.Tunnels {
			items = append(items, cliTunnelListItem{Pen: cfg.Zone, TunnelInfoDTO: t})
		}
		return items, nil
	}

	base := s.base()
	pens := state.LoadInstalledPenConfigs(base)
	if len(pens) == 0 {
		return nil, errorf("this computer hasn't joined any pens yet (run '%s join' first)", cliBinaryName())
	}
	sort.Slice(pens, func(i, j int) bool { return pens[i].Zone < pens[j].Zone })

	items := make([]cliTunnelListItem, 0)
	var firstErr error
	reachedAny := false
	for _, cfg := range pens {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		var resp agent.TunnelsListResp
		rerr := s.rpc()(rctx, filepath.Join(base, cfg.Zone), cfg, http.MethodGet, "/pen-lock/tunnels", nil, &resp)
		cancel()
		if rerr != nil {
			if firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		reachedAny = true
		for _, t := range resp.Tunnels {
			items = append(items, cliTunnelListItem{Pen: cfg.Zone, TunnelInfoDTO: t})
		}
	}
	if !reachedAny && firstErr != nil {
		return nil, wrapTunnelError(firstErr)
	}
	return items, nil
}

func (s *desktopTunnelService) Stop(ctx context.Context, pen string, req agent.TunnelStopReq) (string, *agent.TunnelStopResp, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return "", nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithTimeout(ctx, tunnelRPCTimeout)
	defer cancel()
	var resp agent.TunnelStopResp
	if err := s.rpc()(rctx, dir, cfg, http.MethodPost, "/pen-lock/tunnels/stop", req, &resp); err != nil {
		return "", nil, wrapTunnelError(err)
	}
	return cfg.Zone, &resp, nil
}

func wrapTunnelError(err error) error {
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
	var rpcErr *agent.PenLockRPCError
	if errors.As(err, &rpcErr) && rpcErr.Code == agent.TunnelErrCodeDirectRequired {
		return clierr.Errorf("%s", penapi.SanitizeAPIErrorMsg(rpcErr.Msg))
	}
	return clierr.WrapErrorf(err, "%s", penapi.SanitizeAPIErrorMsg(err.Error()))
}

func formatTunnelPortsSummary(ports []uint16) string {
	if len(ports) == 0 {
		return ""
	}
	if len(ports) == 1 {
		return fmt.Sprintf("127.0.0.1:%d", ports[0])
	}
	contiguous := true
	for i := 1; i < len(ports); i++ {
		if ports[i] != ports[i-1]+1 {
			contiguous = false
			break
		}
	}
	if contiguous {
		return fmt.Sprintf("127.0.0.1:%d-%d", ports[0], ports[len(ports)-1])
	}
	return fmt.Sprintf("127.0.0.1:%d (+%d more)", ports[0], len(ports)-1)
}

func formatTunnelStatusLabel(info agent.TunnelInfoDTO) string {
	switch info.Status {
	case "active":
		if info.Direct {
			return fmt.Sprintf("Direct P2P · %.0f ms", info.LatencyMs)
		}
		return "Active"
	case "reconnecting":
		return "Reconnecting (re-punching direct P2P…)"
	case "lost":
		if cleanErr := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(info.Error)); cleanErr != "" {
			return cleanErr
		}
		return agent.DirectConnectionLostMsg
	default:
		return orDash(penapi.SanitizeAPIErrorMsg(info.Status))
	}
}

type tunnelRunner struct {
	ui  *ui.UI
	svc tunnelService
}

func newTunnelRunner(u *ui.UI, svc tunnelService) *tunnelRunner {
	if u == nil {
		u = ui.Default()
	}
	if svc == nil {
		svc = newDefaultTunnelService()
	}
	return &tunnelRunner{ui: u, svc: svc}
}

func validateTunnelNameAndSubPen(rawName, rawSubPen string) (name, subPen string, err error) {
	for _, arg := range []string{rawName, rawSubPen} {
		if err := RejectSeedBearingArgv(arg); err != nil {
			return "", "", err
		}
	}
	if strings.TrimSpace(rawSubPen) != "" {
		subPen = strings.ToLower(strings.TrimSpace(rawSubPen))
		if err := penlock.ValidateSubPenSlug(subPen); err != nil {
			return "", "", usageErrorf("invalid --subpen %q: %v", redactSecretArg(rawSubPen), err)
		}
	}
	name = strings.ToLower(strings.TrimSpace(rawName))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return "", "", usageErrorf("invalid share name %q: %v", redactSecretArg(rawName), err)
	}
	return name, subPen, nil
}

func (r *tunnelRunner) runStart(ctx context.Context, rawName, rawSubPen, pen string, localPort int, allowHTTP, asJSON bool) error {
	name, subPen, err := validateTunnelNameAndSubPen(rawName, rawSubPen)
	if err != nil {
		return err
	}
	if localPort < 0 || localPort > portshare.MaxSharePort || (localPort > 0 && localPort < portshare.MinSharePort) {
		return usageErrorf("invalid --port %d: must be in %d..%d", localPort, portshare.MinSharePort, portshare.MaxSharePort)
	}
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	if allowHTTP {
		fmt.Fprintln(r.ui.ErrWriter(), "Warning: --allow-http disables the localhost HTTP-verb guard, allowing web pages open in your browser to send HTTP requests to the local tunnel port (browser-to-localhost SSRF). This flag applies only to this tunnel session and is never persisted to disk.")
	}
	zone, info, err := r.svc.Start(ctx, qPen, agent.TunnelStartReq{
		Name:      name,
		SubPen:    subPen,
		LocalPort: uint16(localPort),
		AllowHTTP: allowHTTP,
	})
	if err != nil {
		return err
	}
	if asJSON {
		return r.ui.WriteJSON(cliTunnelListItem{Pen: zone, TunnelInfoDTO: *info})
	}
	localSummary := formatTunnelPortsSummary(info.LocalPorts)
	if localSummary == "" {
		localSummary = info.LocalAddr
	}
	scopeSuffix := ""
	if info.SubPen != "" {
		scopeSuffix = " (" + info.SubPen + ")"
	}
	r.ui.Say("✓ %s%s -> %s (%s)", info.Name, scopeSuffix, localSummary, formatTunnelStatusLabel(*info))
	r.ui.Say("  Connect your game client to: %s", info.LocalAddr)
	if len(info.RemotePorts) > 0 && len(info.LocalPorts) > 0 && info.LocalPorts[0] != info.RemotePorts[0] {
		r.ui.Say("  Note: local port %d was busy; allocated contiguous fallback block starting at %d.", info.RemotePorts[0], info.LocalPorts[0])
	}
	stopCmd := fmt.Sprintf("%s tunnel stop %s", cliBinaryName(), info.Name)
	if info.SubPen != "" {
		stopCmd += " --subpen " + info.SubPen
	}
	if shortPen := link.ShortPenLabel(zone); shortPen != "" {
		stopCmd += " --pen " + shortPen
	}
	r.ui.Say("  Stop with: %s", stopCmd)
	return nil
}

func (r *tunnelRunner) runList(ctx context.Context, pen string, asJSON bool) error {
	items, err := r.svc.List(ctx, pen)
	if err != nil {
		return err
	}
	if asJSON {
		if items == nil {
			items = []cliTunnelListItem{}
		}
		return r.ui.WriteJSON(items)
	}
	if len(items) == 0 {
		r.ui.Say("No active game/port tunnels.")
		r.ui.Say("  Start one with: %s tunnel <name> [--subpen <slug>] [--pen <pen>]", cliBinaryName())
		return nil
	}
	rows := make([][]string, 0, len(items))
	for _, it := range items {
		scope := "pen"
		if it.SubPen != "" {
			scope = it.SubPen
		}
		localSummary := formatTunnelPortsSummary(it.LocalPorts)
		if localSummary == "" {
			localSummary = orDash(it.LocalAddr)
		}
		rows = append(rows, []string{
			orDash(link.ShortPenLabel(it.Pen)),
			it.Name,
			scope,
			portshare.FormatTargetSpec(it.Proto, it.RemotePorts),
			localSummary,
			formatTunnelStatusLabel(it.TunnelInfoDTO),
		})
	}
	renderAlignedTable(r.ui, "", []string{"PEN", "NAME", "SCOPE", "REMOTE", "LOCAL", "STATUS"}, rows)
	return nil
}

func (r *tunnelRunner) runStop(ctx context.Context, rawName, rawSubPen, pen string, asJSON bool) error {
	name, subPen, err := validateTunnelNameAndSubPen(rawName, rawSubPen)
	if err != nil {
		return err
	}
	qPen, err := resolvePenViewQuery(pen)
	if err != nil {
		return err
	}
	zone, resp, err := r.svc.Stop(ctx, qPen, agent.TunnelStopReq{
		Name:   name,
		SubPen: subPen,
	})
	if err != nil {
		return err
	}
	if asJSON {
		return r.ui.WriteJSON(struct {
			Pen string `json:"pen"`
			*agent.TunnelStopResp
		}{Pen: zone, TunnelStopResp: resp})
	}
	if !resp.Stopped {
		r.ui.Say("No active tunnel named %q on %s.", name, zone)
		return nil
	}
	r.ui.Say("✓ Stopped tunnel %s on %s.", name, zone)
	return nil
}

func newTunnelCmd(h cliHandlers, u *ui.UI) *cobra.Command {
	bin := cliBinaryName()
	r := newTunnelRunner(u, h.tunnel)

	var (
		pen       string
		subPen    string
		localPort int
		allowHTTP bool
		asJSON    bool
	)

	tunnelC := &cobra.Command{
		Use:   "tunnel <name>",
		Short: "Open a local direct P2P game/port tunnel to a shared TCP/UDP server",
		Long: "Open a local loopback forwarder (127.0.0.1:<port>) to a shared game or TCP/UDP\n" +
			"port share over a verified direct P2P WireGuard connection.\n\n" +
			"Examples:\n" +
			"  " + bin + " tunnel minecraft --subpen game-night\n" +
			"  " + bin + " tunnel valheim --port 2456 --pen friends\n" +
			"  " + bin + " tunnel list\n" +
			"  " + bin + " tunnel stop minecraft",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return usageErrorf("usage: %s tunnel <name> [--subpen SLUG] [--port PORT] [--pen PEN]\n  (or '%s tunnel list' / '%s tunnel stop <name>')", bin, bin, bin)
			}
			return r.runStart(cmdContext(cmd), args[0], subPen, pen, localPort, allowHTTP, asJSON)
		},
	}
	tunnelC.Flags().StringVar(&pen, "pen", "", "which pen (short name or full zone; or set HOGMAN_PEN)")
	tunnelC.Flags().StringVar(&subPen, "subpen", "", "sub-pen slug if the game share belongs to a sub-pen")
	tunnelC.Flags().IntVar(&localPort, "port", 0, "preferred local loopback port (falls back to a contiguous free block if busy)")
	tunnelC.Flags().BoolVar(&allowHTTP, "allow-http", false, "opt in to allow raw HTTP verbs over this local TCP tunnel (disables localhost HTTP-verb guard; session-only, never persisted)")
	tunnelC.Flags().BoolVar(&asJSON, "json", false, "output tunnel details as JSON")

	var (
		listPen  string
		listJSON bool
	)
	listC := &cobra.Command{
		Use:   "list",
		Short: "List active local game/port tunnels",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runList(cmdContext(cmd), listPen, listJSON)
		},
	}
	listC.Flags().StringVar(&listPen, "pen", "", "filter to one pen (short name or full zone; or set HOGMAN_PEN)")
	listC.Flags().BoolVar(&listJSON, "json", false, "output active tunnels as JSON")

	var (
		stopPen    string
		stopSubPen string
		stopJSON   bool
	)
	stopC := &cobra.Command{
		Use:   "stop <name>",
		Short: "Stop an active local game/port tunnel",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return usageErrorf("usage: %s tunnel stop <name> [--subpen SLUG] [--pen PEN]", bin)
			}
			return r.runStop(cmdContext(cmd), args[0], stopSubPen, stopPen, stopJSON)
		},
	}
	stopC.Flags().StringVar(&stopPen, "pen", "", "which pen (short name or full zone; or set HOGMAN_PEN)")
	stopC.Flags().StringVar(&stopSubPen, "subpen", "", "sub-pen slug if the tunnel belongs to a sub-pen")
	stopC.Flags().BoolVar(&stopJSON, "json", false, "output result as JSON")

	tunnelC.AddCommand(listC, stopC)
	return tunnelC
}
