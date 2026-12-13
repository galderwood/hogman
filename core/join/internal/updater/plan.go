package updater

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type PenTarget struct {
	Zone string
	Dir  string
	Cfg  *state.AgentConfig
}

type ShareTargetDir struct {
	Zone string
	Name string
	Dir  string
	Cfg  *state.ShareConfig
}

type HostTarget struct {
	Zone string
	Dir  string
	Cfg  *hostd.PenConfig
}

type Plan struct {
	FromRelease bool
	ReleaseBase string
	BaseURL     string
	Host        string
	ControlCA   string
	HostsBase   string
	Pens        []PenTarget
	Shares      []ShareTargetDir
	HostPens    []HostTarget
}

func LoadPenTargets(configBase string) []PenTarget {
	scanned := state.ScanInstalledPens(configBase)
	var pens []PenTarget
	for _, p := range scanned.Pens {
		if p.Config.LoginServer != "" {
			pens = append(pens, PenTarget{Zone: p.Zone, Dir: p.Dir, Cfg: p.Config})
		}
	}
	return pens
}

// LoadHostTargets loads all connected --server host pens under hostsDir.
func LoadHostTargets(hostsDir string) []HostTarget {
	if strings.TrimSpace(hostsDir) == "" {
		return nil
	}
	_, pens, err := hostd.LoadAllLifecycle(hostsDir)
	if err != nil || len(pens) == 0 {
		return nil
	}
	zones := make([]string, 0, len(pens))
	for z := range pens {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	out := make([]HostTarget, 0, len(zones))
	for _, z := range zones {
		p := pens[z]
		if p == nil || strings.TrimSpace(p.Zone) == "" || strings.TrimSpace(p.LoginServer) == "" {
			continue
		}
		dir, derr := state.HostPenDir(hostsDir, p.Zone)
		if derr != nil {
			continue
		}
		out = append(out, HostTarget{Zone: p.Zone, Dir: dir, Cfg: p})
	}
	return out
}

// NormalizePenKey normalizes a user-supplied pen selector: a join link (with or
// without its key), a control host, a full pen zone, or a short pen label.
func NormalizePenKey(arg string) string {
	arg = strings.TrimSpace(arg)
	if strings.Contains(arg, "://") {
		return link.HostOf(arg)
	}
	arg = strings.ToLower(arg)
	if i := strings.IndexAny(arg, "/#?"); i >= 0 {
		arg = arg[:i]
	}
	return strings.TrimSuffix(arg, ".")
}

// MatchPenTargets selects local pens matching key by full zone, control host,
// or first zone label (e.g. "meadow" for "meadow.pens.hogman.network").
func MatchPenTargets(pens []PenTarget, key string) []PenTarget {
	var out []PenTarget
	for _, p := range pens {
		host := ""
		if p.Cfg != nil {
			host = link.HostOf(p.Cfg.LoginServer)
		}
		short := !strings.Contains(key, ".") && strings.HasPrefix(p.Zone, key+".")
		if key == p.Zone || (host != "" && key == host) || short {
			out = append(out, p)
		}
	}
	return out
}

// ZoneList formats pen target zones as a comma-separated list (or "none").
func ZoneList(pens []PenTarget) string {
	if len(pens) == 0 {
		return "none"
	}
	zones := make([]string, len(pens))
	for i, p := range pens {
		zones[i] = p.Zone
	}
	return strings.Join(zones, ", ")
}

// MatchHostTargets selects local --server host pens matching key by full zone,
// control host, or first zone label.
func MatchHostTargets(hosts []HostTarget, key string) []HostTarget {
	var out []HostTarget
	for _, h := range hosts {
		host := ""
		if h.Cfg != nil {
			host = link.HostOf(h.Cfg.LoginServer)
		}
		short := !strings.Contains(key, ".") && strings.HasPrefix(h.Zone, key+".")
		if key == h.Zone || (host != "" && key == host) || short {
			out = append(out, h)
		}
	}
	return out
}

// HostZoneList formats server pen target zones as a comma-separated list (or "none").
func HostZoneList(hosts []HostTarget) string {
	if len(hosts) == 0 {
		return "none"
	}
	zones := make([]string, len(hosts))
	for i, h := range hosts {
		zones[i] = h.Zone
	}
	return strings.Join(zones, ", ")
}

func LoadLocalTargets(configBase, sharesDir string) ([]PenTarget, []ShareTargetDir) {
	pens := LoadPenTargets(configBase)
	var shares []ShareTargetDir
	if pattern, err := filepath.Glob(filepath.Join(sharesDir, "*", "*", "share.json")); err == nil {
		sort.Strings(pattern)
		for _, f := range pattern {
			dir := filepath.Dir(f)
			if c, err := state.LoadShare(dir); err == nil && c.LoginServer != "" &&
				c.Zone != "" && c.Name != "" &&
				c.Zone == filepath.Base(filepath.Dir(dir)) && c.Name == filepath.Base(dir) {
				shares = append(shares, ShareTargetDir{Zone: c.Zone, Name: c.Name, Dir: dir, Cfg: c})
			}
		}
	}
	return pens, shares
}

func ResolvePlan(args []string, pen string, configBase, sharesDir string) (*Plan, error) {
	return ResolvePlanWithHosts(args, pen, configBase, sharesDir, "")
}

func ResolvePlanWithHosts(args []string, pen string, configBase, sharesDir, hostsDir string) (*Plan, error) {
	allPens, allSharesList := LoadLocalTargets(configBase, sharesDir)
	allHostPens := LoadHostTargets(hostsDir)
	penFilter := ""
	if strings.TrimSpace(pen) != "" {
		var err error
		penFilter, err = link.ValidatePenQuery(pen)
		if err != nil {
			return nil, err
		}
	}

	// Default (no explicit server/link and no --pen): update from immutable
	// GitHub Releases (works with 0, 1, or N pens and updates every local copy).
	if len(args) == 0 && penFilter == "" {
		relBase, relHost, err := EffectiveReleaseBase()
		if err != nil {
			return nil, err
		}
		return &Plan{
			FromRelease: true,
			ReleaseBase: relBase,
			Host:        relHost,
			HostsBase:   hostsDir,
			Pens:        allPens,
			Shares:      allSharesList,
			HostPens:    allHostPens,
		}, nil
	}

	if len(args) == 1 {
		baseURL, host, err := ParseSourceURL(args[0])
		if err != nil {
			return nil, err
		}
		plan := &Plan{BaseURL: baseURL, Host: host, HostsBase: hostsDir}
		var matchedZones []string
		seenZone := map[string]bool{}
		for _, p := range allPens {
			if penFilter != "" && !link.PenMatchesQuery(p.Zone, p.Cfg.LoginServer, penFilter) {
				continue
			}
			if !seenZone[p.Zone] {
				seenZone[p.Zone] = true
				matchedZones = append(matchedZones, p.Zone)
			}
			if penFilter != "" && p.Cfg.LoginServer != baseURL {
				return nil, clierr.Errorf("%s uses %s, not %s", p.Zone, p.Cfg.LoginServer, baseURL)
			}
			if p.Cfg.LoginServer == baseURL {
				plan.Pens = append(plan.Pens, p)
				if plan.ControlCA == "" && p.Cfg.ControlCA != "" {
					plan.ControlCA = p.Cfg.ControlCA
				}
			}
		}
		for _, s := range allSharesList {
			if penFilter != "" && !link.PenMatchesQuery(s.Zone, s.Cfg.LoginServer, penFilter) {
				continue
			}
			if !seenZone[s.Zone] {
				seenZone[s.Zone] = true
				matchedZones = append(matchedZones, s.Zone)
			}
			if penFilter != "" && s.Cfg.LoginServer != baseURL {
				return nil, clierr.Errorf("%s uses %s, not %s", s.Zone, s.Cfg.LoginServer, baseURL)
			}
			if s.Cfg.LoginServer == baseURL {
				plan.Shares = append(plan.Shares, s)
				if plan.ControlCA == "" && s.Cfg.ControlCA != "" {
					plan.ControlCA = s.Cfg.ControlCA
				}
			}
		}
		for _, h := range allHostPens {
			if penFilter != "" && !link.PenMatchesQuery(h.Zone, h.Cfg.LoginServer, penFilter) {
				continue
			}
			if !seenZone[h.Zone] {
				seenZone[h.Zone] = true
				matchedZones = append(matchedZones, h.Zone)
			}
			if penFilter != "" && h.Cfg.LoginServer != baseURL {
				return nil, clierr.Errorf("%s uses %s, not %s", h.Zone, h.Cfg.LoginServer, baseURL)
			}
			if h.Cfg.LoginServer == baseURL {
				plan.HostPens = append(plan.HostPens, h)
				if plan.ControlCA == "" && h.Cfg.ControlCA != "" {
					plan.ControlCA = h.Cfg.ControlCA
				}
			}
		}
		if penFilter != "" && len(matchedZones) == 0 {
			return nil, clierr.Errorf("this computer is not on %s", penFilter)
		}
		if penFilter != "" && len(matchedZones) > 1 {
			sort.Strings(matchedZones)
			return nil, clierr.Errorf("%q matches more than one pen (%s); pass the full zone name with --pen", penFilter, strings.Join(matchedZones, ", "))
		}
		return plan, nil
	}

	type source struct {
		baseURL   string
		controlCA string
	}
	sources := map[string]source{}
	zonesSeen := map[string]struct{}{}
	var matchedPens []PenTarget
	var matchedShares []ShareTargetDir
	var matchedHostPens []HostTarget

	for _, p := range allPens {
		if penFilter != "" && !link.PenMatchesQuery(p.Zone, p.Cfg.LoginServer, penFilter) {
			continue
		}
		matchedPens = append(matchedPens, p)
		zonesSeen[p.Zone] = struct{}{}
		cur := sources[p.Cfg.LoginServer]
		cur.baseURL = p.Cfg.LoginServer
		if cur.controlCA == "" && p.Cfg.ControlCA != "" {
			cur.controlCA = p.Cfg.ControlCA
		}
		sources[p.Cfg.LoginServer] = cur
	}
	for _, s := range allSharesList {
		if penFilter != "" && !link.PenMatchesQuery(s.Zone, s.Cfg.LoginServer, penFilter) {
			continue
		}
		matchedShares = append(matchedShares, s)
		zonesSeen[s.Zone] = struct{}{}
		cur := sources[s.Cfg.LoginServer]
		cur.baseURL = s.Cfg.LoginServer
		if cur.controlCA == "" && s.Cfg.ControlCA != "" {
			cur.controlCA = s.Cfg.ControlCA
		}
		sources[s.Cfg.LoginServer] = cur
	}
	for _, h := range allHostPens {
		if penFilter != "" && !link.PenMatchesQuery(h.Zone, h.Cfg.LoginServer, penFilter) {
			continue
		}
		matchedHostPens = append(matchedHostPens, h)
		zonesSeen[h.Zone] = struct{}{}
		cur := sources[h.Cfg.LoginServer]
		cur.baseURL = h.Cfg.LoginServer
		if cur.controlCA == "" && h.Cfg.ControlCA != "" {
			cur.controlCA = h.Cfg.ControlCA
		}
		sources[h.Cfg.LoginServer] = cur
	}

	if len(sources) == 0 {
		if penFilter != "" {
			return nil, clierr.Errorf("this computer is not on %s", penFilter)
		}
		return nil, clierr.Errorf("this computer is not on any pen yet. Pass a link or host: hogman update 'https://<host>'")
	}
	if len(zonesSeen) > 1 && penFilter != "" {
		zones := make([]string, 0, len(zonesSeen))
		for z := range zonesSeen {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		return nil, clierr.Errorf("%q matches more than one pen (%s); pass the full zone name with --pen", penFilter, strings.Join(zones, ", "))
	}
	if len(sources) > 1 {
		zones := make([]string, 0, len(zonesSeen))
		for z := range zonesSeen {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		return nil, clierr.Errorf("this computer is on more than one pen (%s); pick one with --pen ZONE or pass a server address", strings.Join(zones, ", "))
	}

	var only source
	for _, s := range sources {
		only = s
	}
	baseURL, host, err := ParseSourceURL(only.baseURL)
	if err != nil {
		return nil, clierr.Errorf("saved server address %q is invalid: %v", only.baseURL, err)
	}
	return &Plan{
		BaseURL:   baseURL,
		Host:      host,
		ControlCA: only.controlCA,
		HostsBase: hostsDir,
		Pens:      matchedPens,
		Shares:    matchedShares,
		HostPens:  matchedHostPens,
	}, nil
}

func PensOutsidePlan(configBase string, inPlan []PenTarget) []string {
	planned := make(map[string]bool, len(inPlan))
	for _, p := range inPlan {
		planned[p.Zone] = true
	}
	var others []string
	for _, p := range LoadPenTargets(configBase) {
		if !planned[p.Zone] {
			others = append(others, p.Zone)
		}
	}
	return others
}

func PensAndHostsOutsidePlan(configBase, hostsDir string, inPlan []PenTarget, inHostPlan []HostTarget) []string {
	planned := make(map[string]bool, len(inPlan)+len(inHostPlan))
	for _, p := range inPlan {
		planned[p.Zone] = true
	}
	for _, h := range inHostPlan {
		planned[h.Zone] = true
	}
	seen := make(map[string]bool)
	var others []string
	for _, p := range LoadPenTargets(configBase) {
		if !planned[p.Zone] && !seen[p.Zone] {
			seen[p.Zone] = true
			others = append(others, p.Zone)
		}
	}
	for _, h := range LoadHostTargets(hostsDir) {
		if !planned[h.Zone] && !seen[h.Zone] {
			seen[h.Zone] = true
			others = append(others, h.Zone)
		}
	}
	sort.Strings(others)
	return others
}

func FindLegacySameServerPens(configBase, newZone, loginServer string) []PenTarget {
	if loginServer == "" {
		return nil
	}
	var out []PenTarget
	for _, p := range LoadPenTargets(configBase) {
		if p.Zone != newZone && p.Cfg.LoginServer == loginServer {
			out = append(out, p)
		}
	}
	return out
}

type LegacyRetireOps struct {
	Stop   func(dir string, c *state.AgentConfig)
	Logout func(dir string)
}

func DefaultLegacyRetireOps() LegacyRetireOps {
	return LegacyRetireOps{
		Stop: platform.StopAgent,
		Logout: func(dir string) {
			if self, err := os.Executable(); err == nil && self != "" {
				_, _ = platform.Run(self, "__agent-logout", dir)
			}
		},
	}
}

func RetireLegacySameServerPens(oldPens []PenTarget, ops LegacyRetireOps, u *ui.UI) {
	if len(oldPens) == 0 {
		return
	}
	for _, old := range oldPens {
		u.Step("Retiring old %s pen setup", old.Zone)
		if ops.Stop != nil {
			ops.Stop(old.Dir, old.Cfg)
		}
		if ops.Logout != nil {
			ops.Logout(old.Dir)
		}
		if err := os.RemoveAll(old.Dir); err != nil {
			u.Note("could not remove old settings folder %s: %v", old.Dir, err)
		}
	}
}
