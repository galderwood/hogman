package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// cliPortShareSpec is the JSON payload for a scoped TCP/UDP port share
// exchanged with hostd local IPC and persisted in pen.json.
type cliPortShareSpec struct {
	ID                 int64    `json:"id,omitempty"`
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	ConfirmPort        bool     `json:"confirm_port,omitempty"`
}

type cliPortShareAddResult struct {
	PortShare            cliPortShareSpec `json:"port_share"`
	NodePubKeyHex        string           `json:"node_pubkey_hex,omitempty"`
	NeedsPenLockApproval bool             `json:"needs_pen_lock_approval,omitempty"`
	PortShareSAS         string           `json:"port_share_sas,omitempty"`
	PortShareSASCode     string           `json:"port_share_sas_code,omitempty"`
	PortShareSASWords    string           `json:"port_share_sas_words,omitempty"`
}

type cliPenPortShares struct {
	Zone       string             `json:"zone"`
	Running    bool               `json:"running"`
	PortShares []cliPortShareSpec `json:"port_shares"`
}

// isPortShareTargetSpec reports whether raw uses an explicit port-share
// protocol prefix ("tcp:", "udp:", or "tcp+udp:").
func isPortShareTargetSpec(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "tcp:") ||
		strings.HasPrefix(low, "udp:") ||
		strings.HasPrefix(low, "tcp+udp:")
}

func validatePortShareStartSpec(name, what string, o options, configBase string) (cliPortShareSpec, error) {
	if o.privateName {
		return cliPortShareSpec{}, usageErrorf("--private-name is only supported for HTTPS web shares, not TCP/UDP port shares")
	}
	if o.identityHeaders || o.upstreamHost != "" || o.upstreamCertSHA256 != "" || o.upstreamCA != "" || o.upstreamServerName != "" {
		return cliPortShareSpec{}, usageErrorf("HTTP/TLS upstream flags are not supported for raw TCP/UDP port shares")
	}
	for _, arg := range []string{name, what, o.subPen, o.note} {
		if err := RejectSeedBearingArgv(arg); err != nil {
			return cliPortShareSpec{}, err
		}
	}
	var subPen string
	if strings.TrimSpace(o.subPen) != "" {
		if mayContainSecretArg(o.subPen) {
			return cliPortShareSpec{}, usageErrorf("invalid --subpen")
		}
		subPen = strings.ToLower(strings.TrimSpace(o.subPen))
		if err := penlock.ValidateSubPenSlug(subPen); err != nil {
			return cliPortShareSpec{}, usageErrorf("invalid --subpen %q: %v", redactSecretArg(o.subPen), err)
		}
	}
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if cleanName == "list" || cleanName == "stop" {
		return cliPortShareSpec{}, errorf("%q is a reserved command name", cleanName)
	}
	if err := portshare.ValidateName(cleanName); err != nil {
		return cliPortShareSpec{}, errorf("invalid port share name %q: %v", redactSecretArg(name), err)
	}
	spec, err := portshare.ParseTargetSpec(what)
	if err != nil {
		return cliPortShareSpec{}, usageErrorf("invalid target %q: %v", redactSecretArg(what), err)
	}
	internalPorts := state.CollectInstalledInternalPorts(configBase)
	if err := portshare.ValidatePortList(spec.Ports, o.confirmPort, internalPorts); err != nil {
		if errors.Is(err, portshare.ErrPortConfirmationRequired) {
			return cliPortShareSpec{}, errorf("%v.\n  Re-run with --confirm-port if you really intend to expose this service inside your pen.", err)
		}
		return cliPortShareSpec{}, errorf("%v", err)
	}
	return cliPortShareSpec{
		Name:               cleanName,
		SubPen:             subPen,
		Proto:              spec.Proto,
		Ports:              spec.Ports,
		Note:               strings.TrimSpace(o.note),
		AllowFragmentedUDP: o.allowFragmentedUDP,
		ConfirmPort:        o.confirmPort,
	}, nil
}

func defaultIPCAddPortShare(ctx context.Context, hostsBase, zone string, spec cliPortShareSpec) (*cliPortShareAddResult, error) {
	res, err := hostd.IPCEnsurePortShare(ctx, hostsBase, zone, hostd.PortShareRequest{
		Name:               spec.Name,
		SubPen:             spec.SubPen,
		Proto:              spec.Proto,
		Ports:              spec.Ports,
		Note:               spec.Note,
		AllowFragmentedUDP: spec.AllowFragmentedUDP,
		ConfirmPort:        spec.ConfirmPort,
	})
	if err != nil {
		return nil, err
	}
	out := &cliPortShareAddResult{
		PortShare: cliPortShareSpec{
			ID:                 res.PortShare.ID,
			Name:               res.PortShare.Name,
			SubPen:             res.PortShare.SubPen,
			Proto:              res.PortShare.Proto,
			Ports:              res.PortShare.Ports,
			Note:               res.PortShare.Note,
			AllowFragmentedUDP: res.PortShare.AllowFragmentedUDP,
		},
		NeedsPenLockApproval: res.NeedsPenLockApproval,
	}
	if res.PendingPortShareApproval != nil {
		out.NodePubKeyHex = strings.TrimSpace(res.PendingPortShareApproval.NodePubKeyHex)
		out.PortShareSAS = penapi.SanitizeAPIErrorMsg(strings.TrimSpace(res.PendingPortShareApproval.PortShareSAS))
		out.PortShareSASCode = penapi.SanitizeAPIErrorMsg(strings.TrimSpace(res.PendingPortShareApproval.PortShareSASCode))
		out.PortShareSASWords = penapi.SanitizeAPIErrorMsg(strings.TrimSpace(res.PendingPortShareApproval.PortShareSASWords))
	}
	if out.PortShare.Name == "" {
		out.PortShare = spec
	}
	return out, nil
}

func defaultIPCStopPortShare(ctx context.Context, hostsBase, zone, name, subPen string) error {
	return hostd.IPCStopPortShare(ctx, hostsBase, zone, subPen, name, 0)
}

func defaultLoadHostdPortShares(ctx context.Context, hostsBase string) ([]cliPenPortShares, error) {
	if liveList, err := hostd.IPCListPortShares(ctx, hostsBase); err == nil {
		byZone := make(map[string]*cliPenPortShares)
		for _, item := range liveList {
			z := strings.ToLower(strings.TrimSpace(item.Zone))
			if z == "" {
				continue
			}
			grp := byZone[z]
			if grp == nil {
				grp = &cliPenPortShares{Zone: z, Running: item.Running}
				byZone[z] = grp
			} else if item.Running {
				grp.Running = true
			}
			grp.PortShares = append(grp.PortShares, cliPortShareSpec{
				ID:                 item.PortShare.ID,
				Name:               item.PortShare.Name,
				SubPen:             item.PortShare.SubPen,
				Proto:              item.PortShare.Proto,
				Ports:              item.PortShare.Ports,
				Note:               item.PortShare.Note,
				AllowFragmentedUDP: item.PortShare.AllowFragmentedUDP,
			})
		}
		zones := make([]string, 0, len(byZone))
		for z := range byZone {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		out := make([]cliPenPortShares, 0, len(zones))
		for _, z := range zones {
			grp := byZone[z]
			sort.Slice(grp.PortShares, func(i, j int) bool {
				return portshare.CanonicalKey(grp.PortShares[i].SubPen, grp.PortShares[i].Name) <
					portshare.CanonicalKey(grp.PortShares[j].SubPen, grp.PortShares[j].Name)
			})
			out = append(out, *grp)
		}
		return out, nil
	}
	// Fallback to reading persisted hostd lifecycle state when hostd is stopped.
	lc, _, err := hostd.LoadAllLifecycle(hostsBase)
	if err != nil {
		return nil, err
	}
	zones := make([]string, 0, len(lc.Pens))
	for z := range lc.Pens {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	out := make([]cliPenPortShares, 0, len(zones))
	for _, z := range zones {
		psMap := lc.Pens[z].PortShares
		specs := make([]cliPortShareSpec, 0, len(psMap))
		for _, item := range psMap {
			specs = append(specs, cliPortShareSpec{
				ID:                 item.ID,
				Name:               item.Name,
				SubPen:             item.SubPen,
				Proto:              item.Proto,
				Ports:              item.Ports,
				Note:               item.Note,
				AllowFragmentedUDP: item.AllowFragmentedUDP,
			})
		}
		sort.Slice(specs, func(i, j int) bool {
			return portshare.CanonicalKey(specs[i].SubPen, specs[i].Name) <
				portshare.CanonicalKey(specs[j].SubPen, specs[j].Name)
		})
		out = append(out, cliPenPortShares{
			Zone:       z,
			Running:    false,
			PortShares: specs,
		})
	}
	return out, nil
}

func defaultLocalPortShareAttest(ctx context.Context, configBase, zone, name, subPen, proto string, ports []uint16, nodePubHex string, confirmPort bool) (bool, error) {
	if strings.TrimSpace(configBase) == "" || strings.TrimSpace(zone) == "" || strings.TrimSpace(name) == "" || strings.TrimSpace(nodePubHex) == "" {
		return false, nil
	}
	penDir := filepath.Join(configBase, zone)
	if _, err := os.Stat(filepath.Join(penDir, agent.PenLockIPCAddrFilename)); err != nil {
		return false, nil
	}
	penCfg, err := state.LoadAgentConfig(penDir)
	if err != nil || penCfg == nil {
		return false, nil
	}
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	noOverride := false
	var resp agent.PenLockPortShareAttestResp
	err = agent.CallPenLockRPC(actx, penDir, penCfg, http.MethodPost, "/pen-lock/port-share-attest", agent.PenLockPortShareAttestReq{
		Name:          name,
		SubPen:        subPen,
		Proto:         proto,
		Ports:         ports,
		NodePubKeyHex: strings.TrimSpace(nodePubHex),
		OwnerOverride: &noOverride,
		RefuseRebind:  true,
		ConfirmPort:   confirmPort,
	}, &resp)
	return true, err
}

func defaultLocalPortShareUnshare(ctx context.Context, configBase, zone, name, subPen string) {
	if strings.TrimSpace(configBase) == "" || strings.TrimSpace(zone) == "" || strings.TrimSpace(name) == "" {
		return
	}
	penDir := filepath.Join(configBase, zone)
	if _, err := os.Stat(filepath.Join(penDir, agent.PenLockIPCAddrFilename)); err != nil {
		return
	}
	penCfg, err := state.LoadAgentConfig(penDir)
	if err != nil || penCfg == nil {
		return
	}
	uctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var resp agent.PenLockPortShareUnshareResp
	_ = agent.CallPenLockRPC(uctx, penDir, penCfg, http.MethodPost, "/pen-lock/port-share-unshare", agent.PenLockPortShareUnshareReq{
		Name:   name,
		SubPen: subPen,
	}, &resp)
}

func (r *shareRunner) startPortShare(ctx context.Context, name, what string, o options) error {
	spec, err := validatePortShareStartSpec(name, what, o, r.configBase())
	if err != nil {
		return err
	}
	if strings.TrimSpace(o.stateDir) != "" {
		return errorf("sealed --state-dir mode is not supported for TCP/UDP port shares")
	}

	hostsBase := r.hostsBase()
	st, live, err := r.loadHostdStatus(ctx, hostsBase)
	if err != nil {
		return errorf("could not read server state: %v", err)
	}
	targetPen, err := resolveServerPenSummary(st.Pens, o.pen)
	if err != nil {
		return err
	}
	if !live {
		return errorf("host daemon is not running; run '%s start' first", cliBinaryName())
	}

	if targetPen.PenLocked && !targetPen.ConsoleEnabled && !targetPen.PendingConsole && targetPen.NodePubKeyHex != "" && r.localEnsureServerDevice != nil {
		attempted, aerr := r.localEnsureServerDevice(ctx, r.configBase(), targetPen.Zone, targetPen.NodePubKeyHex, "")
		if attempted && aerr != nil && r.isVerbose() {
			r.ui.Note("Pen Lock could not automatically approve local server %s (%v); continuing.", targetPen.Zone, aerr)
		}
	}

	addFn := r.ipcAddPortShare
	if addFn == nil {
		addFn = defaultIPCAddPortShare
	}
	res, err := addFn(ctx, hostsBase, targetPen.Zone, spec)
	if err != nil {
		if errors.Is(err, hostd.ErrIPCUnavailable) {
			return errorf("host daemon is not running; run '%s start' first", cliBinaryName())
		}
		var ipcErr *hostd.IPCError
		if errors.As(err, &ipcErr) && ipcErr.Code == "port_confirmation_required" {
			return errorf("%s\n  Re-run with --confirm-port to proceed.", ipcErr.Msg)
		}
		return errorf("could not start port share: %v", err)
	}

	effectiveName := strings.ToLower(strings.TrimSpace(res.PortShare.Name))
	if effectiveName == "" || penlock.ValidatePortShareNameForOwner(spec.SubPen, effectiveName) != nil {
		effectiveName = spec.Name
	}

	nodePubHex := strings.TrimSpace(res.NodePubKeyHex)
	if nodePubHex == "" {
		nodePubHex = strings.TrimSpace(targetPen.NodePubKeyHex)
	}
	needsApproval := res.NeedsPenLockApproval || targetPen.PenLocked
	if needsApproval && nodePubHex != "" && r.localPortShareAttest != nil {
		attempted, aerr := r.localPortShareAttest(ctx, r.configBase(), targetPen.Zone, effectiveName, spec.SubPen, spec.Proto, spec.Ports, nodePubHex, spec.ConfirmPort)
		if attempted && aerr == nil {
			needsApproval = false
		} else if attempted && aerr != nil && r.isVerbose() {
			r.ui.Note("Pen Lock could not automatically approve port share %s (%v); approve manually below.", effectiveName, aerr)
		}
	}

	targetDisplay := portshare.FormatTargetSpec(spec.Proto, spec.Ports)
	scopeLabel := targetPen.Zone
	if spec.SubPen != "" {
		scopeLabel = spec.SubPen + " / " + targetPen.Zone
	}
	r.ui.Say("✓ %s (%s) is shared in %s", effectiveName, targetDisplay, scopeLabel)

	tunnelCmd := fmt.Sprintf("%s tunnel %s", cliBinaryName(), effectiveName)
	if spec.SubPen != "" {
		tunnelCmd += " --subpen " + spec.SubPen
	}
	if shortPen := link.ShortPenLabel(targetPen.Zone); shortPen != "" {
		tunnelCmd += " --pen " + shortPen
	}
	r.ui.Say("  Players connect with: %s", tunnelCmd)
	if needsApproval {
		sasDisplay := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(res.PortShareSAS))
		sasCode := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(res.PortShareSASCode))
		sasWords := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(res.PortShareSASWords))
		if sasDisplay == "" && sasCode != "" {
			if sasWords != "" {
				sasDisplay = sasCode + " (" + sasWords + ")"
			} else {
				sasDisplay = sasCode
			}
		}
		if sasCode == "" && sasDisplay != "" {
			if first, _, ok := strings.Cut(sasDisplay, " "); ok {
				sasCode = first
			} else {
				sasCode = sasDisplay
			}
		}
		if sasDisplay != "" {
			r.ui.Say("\n  Verification code:  %s", r.ui.HighlightSAS(sasDisplay))
		}
		// GS-CRIT-01 + GS-MED-14: Always construct approve command locally —
		// never trust or echo raw remote console ApproveCmd strings.
		approveCmd := fmt.Sprintf("%s lock approve-port-share %s", cliBinaryName(), effectiveName)
		if spec.SubPen != "" {
			approveCmd += " --subpen " + spec.SubPen
		}
		if sasCode != "" {
			approveCmd += " --sas " + sasCode
		} else {
			approveCmd += " --sas <6-digit-code>"
		}
		if spec.ConfirmPort {
			approveCmd += " --confirm-port"
		}
		if shortPen := link.ShortPenLabel(targetPen.Zone); shortPen != "" {
			approveCmd += " --pen " + shortPen
		}
		r.ui.Say("\nNext: Approve this port share on your main device (Pen Lock):")
		r.ui.Say("  %s", approveCmd)
	}
	return nil
}

func (r *shareRunner) findMatchingPortShare(ctx context.Context, hostsBase, rawName, rawPen, rawSubPen string) (zone string, match *cliPortShareSpec, err error) {
	for _, arg := range []string{rawName, rawSubPen} {
		if err := RejectSeedBearingArgv(arg); err != nil {
			return "", nil, err
		}
	}
	cleanName := strings.ToLower(strings.TrimSpace(rawName))
	if cleanName == "" || strings.Contains(cleanName, "/") || strings.Contains(cleanName, ":") {
		return "", nil, nil
	}
	var subPen string
	if strings.TrimSpace(rawSubPen) != "" {
		if mayContainSecretArg(rawSubPen) {
			return "", nil, usageErrorf("invalid --subpen")
		}
		subPen = strings.ToLower(strings.TrimSpace(rawSubPen))
		if err := penlock.ValidateSubPenSlug(subPen); err != nil {
			return "", nil, usageErrorf("invalid --subpen %q: %v", redactSecretArg(rawSubPen), err)
		}
	}
	penFilter, err := resolveServerPenQuery(rawPen)
	if err != nil {
		return "", nil, err
	}
	loadFn := r.ipcListPortShares
	if loadFn == nil {
		loadFn = defaultLoadHostdPortShares
	}
	pens, lerr := loadFn(ctx, hostsBase)
	if lerr != nil {
		return "", nil, nil
	}
	type hit struct {
		zone string
		ps   cliPortShareSpec
	}
	var hits []hit
	for _, p := range pens {
		if penFilter != "" && !link.PenMatchesQuery(p.Zone, "", penFilter) {
			continue
		}
		for _, ps := range p.PortShares {
			if strings.EqualFold(ps.Name, cleanName) && strings.EqualFold(ps.SubPen, subPen) {
				hits = append(hits, hit{zone: p.Zone, ps: ps})
			}
		}
	}
	if len(hits) == 0 {
		return "", nil, nil
	}
	if len(hits) > 1 {
		zones := make([]string, len(hits))
		for i, h := range hits {
			zones[i] = h.zone
		}
		slices.Sort(zones)
		return "", nil, errorf("port share %q exists on multiple pens (%s); pass --pen <zone>", cleanName, strings.Join(zones, ", "))
	}
	h := hits[0]
	return h.zone, &h.ps, nil
}
