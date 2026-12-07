package main

import (
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

type diagRunner struct {
	ui         *ui.UI
	configBase func() string
	probeDiag  func(dir string, cfg *state.AgentConfig, probe bool, timeout time.Duration) (*agent.DiagReport, agent.EndpointState, error)
	now        func() time.Time
}

func defaultDiagRunner(u *ui.UI) *diagRunner {
	if u == nil {
		u = ui.Default()
	}
	return &diagRunner{
		ui:         u,
		configBase: state.ConfigBase,
		probeDiag:  agent.ProbeDiag,
		now:        time.Now,
	}
}

func (r *diagRunner) cfgBase() string {
	if r.configBase != nil {
		return r.configBase()
	}
	return state.ConfigBase()
}

func (r *diagRunner) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func (r *diagRunner) resolveTargets(cmdName string, args []string) ([]updater.PenTarget, error) {
	if len(args) > 1 {
		return nil, usageErrorf("usage: %s %s [pen]", cliBinaryName(), cmdName)
	}
	allPens := updater.LoadPenTargets(r.cfgBase())
	if len(allPens) == 0 {
		return nil, errorf("no pens installed on this computer")
	}
	if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
		key := updater.NormalizePenKey(args[0])
		matched := updater.MatchPenTargets(allPens, key)
		if len(matched) == 0 {
			return nil, errorf("this computer isn't in a pen called %s (pens here: %s)", key, updater.ZoneList(allPens))
		}
		if len(matched) > 1 {
			return nil, errorf("%s matches more than one pen here (%s); give the full name", key, updater.ZoneList(matched))
		}
		return matched, nil
	}
	return allPens, nil
}

func (r *diagRunner) runNetcheck(args []string, o options) error {
	targets, err := r.resolveTargets("netcheck", args)
	if err != nil {
		return err
	}
	probeFn := r.probeDiag
	if probeFn == nil {
		probeFn = agent.ProbeDiag
	}

	reports := make([]*agent.DiagReport, 0, len(targets))
	allHealthy := true
	for _, t := range targets {
		var sp *ui.Spinner
		if !o.jsonOut {
			sp = r.ui.Spin("Checking connectivity for %s", t.Zone)
		}
		rep, epState, perr := probeFn(t.Dir, t.Cfg, true, 6*time.Second)
		sp.Stop()
		if perr != nil || rep == nil {
			allHealthy = false
			errMsg := "agent is not running"
			if perr != nil {
				errMsg = perr.Error()
			}
			if epState == agent.EndpointDown {
				errMsg = fmt.Sprintf("not running (start with '%s start %s')", cliBinaryName(), t.Zone)
			}
			rep = &agent.DiagReport{
				Zone:  t.Zone,
				Up:    false,
				Error: errMsg,
				Peers: []agent.DiagPeer{},
			}
		} else if rep.Deleted || !rep.Up || !rep.Online || (rep.CorePing != nil && !rep.CorePing.OK) {
			allHealthy = false
		}
		reports = append(reports, rep)
	}

	if o.jsonOut {
		return r.ui.WriteJSON(reports)
	}

	for i, rep := range reports {
		if i > 0 {
			r.ui.Say("")
		}
		r.printNetcheckReport(rep)
	}
	if !allHealthy {
		return errorf("one or more pens failed connectivity checks")
	}
	return nil
}

func (r *diagRunner) printNetcheckReport(rep *agent.DiagReport) {
	icon := "✓"
	if rep.Deleted || !rep.Up || !rep.Online || (rep.CorePing != nil && !rep.CorePing.OK) {
		icon = "✗"
	}
	r.ui.Say("%s %s", icon, rep.Zone)
	if rep.Deleted {
		r.ui.Say("  State:    deleted (run '%s leave %s')", cliBinaryName(), rep.Zone)
		return
	}
	if !rep.Up && rep.BackendState == "" {
		r.ui.Say("  State:    down — %s", rep.Error)
		return
	}

	ctrlState := "offline"
	if rep.Online {
		ctrlState = "online"
	}
	if rep.ControlHost != "" {
		r.ui.Say("  Control:  %s (%s, backend=%s)", ctrlState, rep.ControlHost, orDash(rep.BackendState))
	} else {
		r.ui.Say("  Control:  %s (backend=%s)", ctrlState, orDash(rep.BackendState))
	}

	relayLabel := "none"
	if rep.HomeDERP > 0 || rep.HomeDERPCode != "" {
		if rep.HomeDERP > 0 && rep.HomeDERPCode != "" {
			relayLabel = fmt.Sprintf("derp-%d (%s)", rep.HomeDERP, rep.HomeDERPCode)
		} else if rep.HomeDERPCode != "" {
			relayLabel = rep.HomeDERPCode
		} else {
			relayLabel = fmt.Sprintf("derp-%d", rep.HomeDERP)
		}
		if rep.HomeDERPHost != "" {
			relayLabel += " @ " + rep.HomeDERPHost
		}
	}
	r.ui.Say("  Relay:    %s (%d active)", relayLabel, rep.ActiveDERPs)

	if rep.CorePing != nil {
		p := rep.CorePing
		if p.OK {
			via := "relay"
			if p.Direct {
				via = "direct " + p.Endpoint
			} else if p.DERPCode != "" {
				via = "relay " + p.DERPCode
			} else if p.DERPRegion > 0 {
				via = fmt.Sprintf("relay derp-%d", p.DERPRegion)
			}
			r.ui.Say("  Core:     ok (%s, %.1f ms via %s)", p.IP, p.LatencyMs, via)
		} else {
			r.ui.Say("  Core:     failed (%s)", orDash(p.Error))
		}
	}

	if rep.Wake.Refreshes > 0 {
		last := ""
		if !rep.Wake.LastWakeAt.IsZero() {
			last = fmt.Sprintf(", last %s ago after %s pause", formatAge(r.clock().Sub(rep.Wake.LastWakeAt)), orDash(rep.Wake.LastWakeSlept))
		}
		r.ui.Say("  Wake:     %d refresh(es)%s", rep.Wake.Refreshes, last)
	}

	if rep.Error != "" {
		r.ui.Say("  Error:    %s", rep.Error)
	}
	for _, h := range rep.Health {
		r.ui.Say("  Health:   ! %s", h)
	}
}

func (r *diagRunner) runPeers(args []string, o options) error {
	targets, err := r.resolveTargets("peers", args)
	if err != nil {
		return err
	}
	probeFn := r.probeDiag
	if probeFn == nil {
		probeFn = agent.ProbeDiag
	}

	reports := make([]*agent.DiagReport, 0, len(targets))
	allUp := true
	for _, t := range targets {
		rep, epState, perr := probeFn(t.Dir, t.Cfg, false, 3*time.Second)
		if perr != nil || rep == nil {
			allUp = false
			errMsg := "agent is not running"
			if perr != nil {
				errMsg = perr.Error()
			}
			if epState == agent.EndpointDown {
				errMsg = fmt.Sprintf("not running (start with '%s start %s')", cliBinaryName(), t.Zone)
			}
			rep = &agent.DiagReport{
				Zone:  t.Zone,
				Up:    false,
				Error: errMsg,
				Peers: []agent.DiagPeer{},
			}
		} else if rep.Deleted || !rep.Up {
			allUp = false
		}
		reports = append(reports, rep)
	}

	if o.jsonOut {
		return r.ui.WriteJSON(reports)
	}

	for i, rep := range reports {
		if i > 0 {
			r.ui.Say("")
		}
		r.printPeersReport(rep)
	}
	if !allUp {
		return errorf("one or more pens are not running")
	}
	return nil
}

func (r *diagRunner) printPeersReport(rep *agent.DiagReport) {
	selfIP := "-"
	if len(rep.SelfIPs) > 0 {
		selfIP = rep.SelfIPs[0]
	}
	r.ui.Say("%s (this device: %s %s, relay: %s)", rep.Zone, orDash(rep.Hostname), selfIP, orDash(rep.HomeDERPCode))
	if rep.Deleted {
		r.ui.Say("  deleted — run '%s leave %s'", cliBinaryName(), rep.Zone)
		return
	}
	if !rep.Up && rep.BackendState == "" {
		r.ui.Say("  down — %s", rep.Error)
		return
	}
	if len(rep.Peers) == 0 {
		r.ui.Say("  (no peers visible)")
		return
	}

	tw := tabwriter.NewWriter(r.ui.OutWriter(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  NAME\tIP\tROLE\tSTATUS\tPATH\tHANDSHAKE\tTRAFFIC")
	now := r.clock()
	for _, p := range rep.Peers {
		ip := "-"
		if len(p.IPs) > 0 {
			ip = p.IPs[0]
		}
		role := peerRoleLabel(p.Tags)
		status := "offline"
		if p.Online {
			if p.Active {
				status = "active"
			} else {
				status = "online"
			}
		}
		path := "-"
		switch p.Connection {
		case "direct":
			path = "direct " + p.CurAddr
		case "relay":
			path = "relay " + p.Relay
		}
		hs := "-"
		if p.LastHandshake != "" {
			if ts, err := time.Parse(time.RFC3339, p.LastHandshake); err == nil {
				hs = formatAge(now.Sub(ts)) + " ago"
			}
		}
		traffic := fmt.Sprintf("rx %s / tx %s", formatBytes(p.RxBytes), formatBytes(p.TxBytes))
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n", orDash(p.HostName), ip, role, status, path, hs, traffic)
	}
	_ = tw.Flush()
}

func peerRoleLabel(tags []string) string {
	for _, t := range tags {
		if t == "tag:infra" {
			return "core"
		}
	}
	for _, t := range tags {
		if t == "tag:server" {
			return "share"
		}
	}
	return "device"
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKiB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1fMiB", float64(n)/(1024*1024))
	default:
		return fmt.Sprintf("%.1fGiB", float64(n)/(1024*1024*1024))
	}
}
