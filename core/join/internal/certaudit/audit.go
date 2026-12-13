package certaudit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

const (
	defaultCTSourceName = "crt.sh"
	defaultCTBaseURL    = "https://crt.sh/"
	// maxCTResponseBytes caps CT JSON payloads (fail closed, never truncate).
	maxCTResponseBytes = 8 << 20 // 8 MiB
	ctQueryTimeout     = 25 * time.Second
	dirFetchTimeout    = 15 * time.Second
)

// Options controls `hogman audit-certs` output formatting.
type Options struct {
	JSONOut        bool
	IncludeExpired bool
}

type directoryNameEntry struct {
	Name   string `json:"name"`
	Member string `json:"member,omitempty"`
}

// Finding summarizes one deduplicated certificate entry found in Certificate
// Transparency logs for a pen zone.
type Finding struct {
	Name             string   `json:"name"`
	Issuer           string   `json:"issuer"`
	IssuerOrg        string   `json:"issuer_org,omitempty"`
	SerialNumber     string   `json:"serial_number,omitempty"`
	Known            bool     `json:"known"`
	ExpectedIssuer   bool     `json:"expected_issuer"`
	LocalShare       bool     `json:"local_share,omitempty"`
	LocalSerialMatch *bool    `json:"local_serial_match,omitempty"`
	PriorRenewal     bool     `json:"prior_renewal,omitempty"`
	Unexpected       bool     `json:"unexpected"`
	Reasons          []string `json:"reasons,omitempty"`
	NotBefore        string   `json:"not_before,omitempty"`
	NotAfter         string   `json:"not_after,omitempty"`
	LatestID         int64    `json:"latest_id,omitempty"`
	CTEntries        int      `json:"ct_entries"`
}

// Report is the structured result of `hogman audit-certs`.
type Report struct {
	OK                bool      `json:"ok"`
	Zone              string    `json:"zone"`
	Source            string    `json:"source"`
	CheckedAt         string    `json:"checked_at"`
	KnownNames        []string  `json:"known_names"`
	LocalCertWarnings []string  `json:"local_cert_warnings,omitempty"`
	ActiveChecked     int       `json:"active_checked"`
	ExpiredCount      int       `json:"expired_count"`
	UnexpectedCount   int       `json:"unexpected_count"`
	Findings          []Finding `json:"findings"`
	Expired           []Finding `json:"expired,omitempty"`
}

// Runner executes Certificate Transparency audits for a joined pen.
type Runner struct {
	ui             *ui.UI
	version        string
	binaryName     string
	configBase     func() string
	sharesBase     func() string
	hostsBase      func() string
	now            func() time.Time
	sourceName     string
	ctBaseURL      string
	ctClient       *http.Client
	verifyEndpoint func(dir string, cfg *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail)
	fetchDirectory func(ctx context.Context, cfg *state.AgentConfig) ([]string, error)
}

// NewRunner returns a Runner wired to production config, agent, and CT defaults.
func NewRunner(u *ui.UI, version, binaryName string) *Runner {
	if u == nil {
		u = ui.Default()
	}
	if strings.TrimSpace(binaryName) == "" {
		binaryName = "hogman"
	}
	if strings.TrimSpace(version) == "" {
		version = "dev"
	}
	return &Runner{
		ui:             u,
		version:        version,
		binaryName:     binaryName,
		configBase:     state.ConfigBase,
		sharesBase:     state.SharesBase,
		hostsBase:      state.HostsBase,
		now:            time.Now,
		sourceName:     defaultCTSourceName,
		ctBaseURL:      defaultCTBaseURL,
		verifyEndpoint: agent.VerifyEndpointDetail,
		fetchDirectory: fetchPenDirectoryNames,
	}
}

func (r *Runner) cfgBase() string {
	if r.configBase != nil {
		return r.configBase()
	}
	return state.ConfigBase()
}

func (r *Runner) sharesDir() string {
	if r.sharesBase != nil {
		return r.sharesBase()
	}
	return state.SharesBase()
}

func (r *Runner) hostsDir() string {
	if r.hostsBase != nil {
		return r.hostsBase()
	}
	return state.HostsBase()
}

func (r *Runner) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) ctSource() string {
	if strings.TrimSpace(r.sourceName) != "" {
		return r.sourceName
	}
	return defaultCTSourceName
}

func (r *Runner) binName() string {
	if strings.TrimSpace(r.binaryName) != "" {
		return r.binaryName
	}
	return "hogman"
}

func (r *Runner) clientVersion() string {
	if strings.TrimSpace(r.version) != "" {
		return r.version
	}
	return "dev"
}

// Run audits public CT logs against the target pen's live directory and local
// share certificates.
func (r *Runner) Run(args []string, o Options) error {
	if len(args) > 1 {
		return clierr.UsageErrorf("usage: %s audit-certs [pen]", r.binName())
	}
	allPens := updater.LoadPenTargets(r.cfgBase())
	if len(allPens) == 0 {
		return clierr.Errorf("no pens installed on this computer")
	}

	var target updater.PenTarget
	if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
		key := updater.NormalizePenKey(args[0])
		matched := updater.MatchPenTargets(allPens, key)
		if len(matched) == 0 {
			return clierr.Errorf("this computer isn't in a pen called %s (pens here: %s)", key, updater.ZoneList(allPens))
		}
		if len(matched) > 1 {
			return clierr.Errorf("%s matches more than one pen here (%s); give the full name", key, updater.ZoneList(matched))
		}
		target = matched[0]
	} else {
		if len(allPens) > 1 {
			return clierr.Errorf("more than one pen is installed here (%s); specify which pen to check (e.g. %s audit-certs <pen>)",
				updater.ZoneList(allPens), r.binName())
		}
		target = allPens[0]
	}

	zone := normalizeDNSName(target.Zone)
	if zone == "" {
		return clierr.Errorf("invalid pen zone %q", target.Zone)
	}

	// Verify the local pen agent BEFORE making any external CT request so we
	// never leak a pen zone to crt.sh when we cannot fetch its live directory.
	verifyFn := r.verifyEndpoint
	if verifyFn == nil {
		verifyFn = agent.VerifyEndpointDetail
	}
	st, detail := verifyFn(target.Dir, target.Cfg)
	switch st {
	case agent.EndpointUp:
	case agent.EndpointDeleted:
		return clierr.Errorf("%s has been deleted; run '%s leave %s' to remove it", zone, r.binName(), zone)
	case agent.EndpointSquatted:
		return clierr.Errorf("local proxy for %s is squatted by another process; refusing to read pen directory", zone)
	default:
		reason := ""
		if detail.Reason != "" {
			reason = " (" + detail.Reason + ")"
		}
		return clierr.Errorf("%s is not running%s; start it first with '%s start %s'", zone, reason, r.binName(), zone)
	}

	dirFn := r.fetchDirectory
	if dirFn == nil {
		dirFn = fetchPenDirectoryNames
	}
	dirCtx, dirCancel := context.WithTimeout(context.Background(), dirFetchTimeout)
	dirNames, err := dirFn(dirCtx, target.Cfg)
	dirCancel()
	if err != nil {
		return clierr.Errorf("could not read pen directory from https://home.%s/api/directory: %v", zone, err)
	}

	known := buildKnownPenHostnames(zone, dirNames, r.sharesDir(), r.hostsDir(), target.Cfg)
	localInfo, localWarnings := loadLocalShareCertInfo(zone, r.sharesDir())
	hostInfo, hostWarnings := loadLocalHostCertInfo(zone, r.hostsDir())
	for fqdn, hInfo := range hostInfo {
		if existing, ok := localInfo[fqdn]; ok {
			for s := range hInfo.knownSerials {
				existing.knownSerials[s] = true
			}
			if hInfo.currentNotBefore.After(existing.currentNotBefore) {
				existing.currentNotBefore = hInfo.currentNotBefore
			}
		} else {
			localInfo[fqdn] = hInfo
		}
	}
	if len(hostWarnings) > 0 {
		localWarnings = append(localWarnings, hostWarnings...)
		sort.Strings(localWarnings)
	}
	// Personal dashboard certificates (my.<handle>.<zone>) are legitimately issued
	// independently by each personal device a member joins to the pen, so add their
	// discovered FQDNs to known (verifying hostname + trusted CA issuer) without
	// enforcing single-machine localInfo serial_mismatch exclusivity.
	dashInfo, dashWarnings := loadLocalDashboardCertInfo(zone, target.Dir, target.Cfg)
	if len(dashInfo) > 0 {
		knownSet := make(map[string]struct{}, len(known)+len(dashInfo))
		for _, k := range known {
			knownSet[k] = struct{}{}
		}
		for fqdn := range dashInfo {
			knownSet[fqdn] = struct{}{}
		}
		known = make([]string, 0, len(knownSet))
		for k := range knownSet {
			known = append(known, k)
		}
		sort.Strings(known)
	}
	if len(dashWarnings) > 0 {
		localWarnings = append(localWarnings, dashWarnings...)
		sort.Strings(localWarnings)
	}

	src := r.ctSource()
	// Always disclose on stderr which external public CT service is queried
	// (opt-in only, never background polled).
	r.ui.Note("Querying public Certificate Transparency log (%s) for %s — this reveals to %s that you checked this zone.", src, zone, src)

	var sp *ui.Spinner
	if !o.JSONOut {
		sp = r.ui.Spin("Querying %s for %s", src, zone)
	}
	ctCtx, ctCancel := context.WithTimeout(context.Background(), ctQueryTimeout)
	entries, err := r.queryCTLog(ctCtx, zone)
	ctCancel()
	sp.Stop()
	if err != nil {
		return clierr.Errorf("could not query %s for %s: %v", src, zone, err)
	}

	rep := evaluateCTAudit(zone, src, r.clock(), known, localInfo, localWarnings, entries, o.IncludeExpired)
	if o.JSONOut {
		return r.ui.WriteJSON(rep)
	}

	printCertAuditReport(r.ui, rep, o.IncludeExpired)
	if !rep.OK {
		return clierr.Errorf("found %d unexpected active certificate(s) for %s", rep.UnexpectedCount, zone)
	}
	return nil
}

func fetchPenDirectoryNames(ctx context.Context, cfg *state.AgentConfig) ([]string, error) {
	if cfg == nil {
		return nil, errors.New("missing agent config")
	}
	if _, ok := state.ParseStrictHogmanPort(cfg.ProxyAddr); !ok {
		return nil, fmt.Errorf("invalid local proxy address %q", cfg.ProxyAddr)
	}
	pu, err := url.Parse(cfg.ProxyURL())
	if err != nil || pu == nil || pu.Host == "" {
		return nil, fmt.Errorf("invalid local proxy URL %q", cfg.ProxyURL())
	}
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	hc := &http.Client{
		Timeout: dirFetchTimeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			Proxy:             http.ProxyURL(pu),
			DialContext:       loopbackdns.NewDialContext(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}),
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	zone := normalizeDNSName(cfg.Zone)
	var entries []directoryNameEntry
	if _, err := penapi.HomeAPICtx(ctx, hc, cfg.Zone, http.MethodGet, "/directory", nil, &entries); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries)+4)
	for _, e := range entries {
		if n := normalizeDNSName(e.Name); n != "" {
			names = append(names, n)
		}
		if zone != "" {
			if h := strings.ToLower(strings.TrimSpace(e.Member)); state.ValidDashboardHandle(h) {
				names = append(names, "my."+h+"."+zone)
			}
		}
	}
	if zone != "" {
		// Best-effort: include this member's personal dashboard host from /me.
		var me penapi.MeView
		if _, merr := penapi.HomeAPICtx(ctx, hc, cfg.Zone, http.MethodGet, "/me", nil, &me); merr == nil {
			if h := strings.ToLower(strings.TrimSpace(me.Member.Handle)); state.ValidDashboardHandle(h) {
				names = append(names, "my."+h+"."+zone)
			}
		}
		// Best-effort (admins only): include active pen members' personal
		// dashboard hosts (my.<member>.<zone>) so legitimate peer dashboard
		// certs do not trigger false alarms while unknown/rogue hosts still fail.
		var members []struct {
			Handle string `json:"handle"`
			Status string `json:"status"`
		}
		if _, merr := penapi.HomeAPICtx(ctx, hc, cfg.Zone, http.MethodGet, "/admin/members", nil, &members); merr == nil {
			for _, m := range members {
				st := strings.ToLower(strings.TrimSpace(m.Status))
				if st != "" && st != "active" {
					continue
				}
				if h := strings.ToLower(strings.TrimSpace(m.Handle)); state.ValidDashboardHandle(h) {
					names = append(names, "my."+h+"."+zone)
				}
			}
		}
	}
	return names, nil
}

func buildKnownPenHostnames(zone string, dirNames []string, sharesDir, hostsDir string, cfg *state.AgentConfig) []string {
	set := map[string]struct{}{
		"home." + zone: {},
	}
	suffix := "." + zone
	if cfg != nil && state.ValidDashboardHandle(cfg.DashboardHandle) {
		set["my."+cfg.DashboardHandle+"."+zone] = struct{}{}
	}
	for _, raw := range dirNames {
		if n := normalizeDNSName(raw); n != "" && strings.HasSuffix(n, suffix) && !strings.HasPrefix(n, "*.") {
			set[n] = struct{}{}
		}
	}
	if sharesDir != "" {
		for _, dir := range state.AllSharesIn(sharesDir, zone) {
			if sc, err := state.LoadShare(dir); err == nil {
				if fqdn := normalizeDNSName(sc.FQDN()); fqdn != "" && strings.HasSuffix(fqdn, suffix) && !strings.HasPrefix(fqdn, "*.") {
					set[fqdn] = struct{}{}
				}
			}
		}
	}
	if hostsDir != "" {
		if pc, err := hostd.LoadPenConfig(hostsDir, zone); err == nil && pc != nil {
			if pc.ConsoleEnabled && pc.ConsoleFQDN != "" {
				if fqdn := normalizeDNSName(pc.ConsoleFQDN); fqdn != "" && strings.HasSuffix(fqdn, suffix) && !strings.HasPrefix(fqdn, "*.") {
					set[fqdn] = struct{}{}
				}
			}
			for _, sh := range pc.Shares {
				if fqdn := normalizeDNSName(sh.FQDN); fqdn != "" && strings.HasSuffix(fqdn, suffix) && !strings.HasPrefix(fqdn, "*.") {
					set[fqdn] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func isPersonalDashboardFQDN(fqdn, zone string) bool {
	rest, ok := strings.CutPrefix(fqdn, "my.")
	if !ok {
		return false
	}
	handle, ok := strings.CutSuffix(rest, "."+zone)
	if !ok {
		return false
	}
	return state.ValidDashboardHandle(handle)
}

// loadLocalDashboardCertInfo scans locally stored CertMagic certificates and
// issued-serials history under <penDir>/dashboard-certs for my.<handle>.<zone>.
func loadLocalDashboardCertInfo(zone, penDir string, cfg *state.AgentConfig) (map[string]*localShareCertInfo, []string) {
	out := map[string]*localShareCertInfo{}
	if penDir == "" || zone == "" {
		return out, nil
	}
	dashDir := filepath.Join(penDir, "dashboard-certs")
	if _, err := os.Stat(dashDir); err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return out, []string{fmt.Sprintf("my.*.%s: local dashboard certs unreadable (%s)",
			penapi.SanitizeAPIErrorMsg(zone), penapi.SanitizeAPIErrorMsg(err.Error()))}
	}

	dashHistory := readIssuedSerialHistory(filepath.Join(dashDir, share.IssuedSerialsFilename))
	certsRoot := filepath.Join(dashDir, "certificates")

	candidates := map[string]struct{}{}
	if cfg != nil && state.ValidDashboardHandle(cfg.DashboardHandle) {
		candidates["my."+cfg.DashboardHandle+"."+zone] = struct{}{}
	}
	for fqdn := range dashHistory {
		if isPersonalDashboardFQDN(fqdn, zone) {
			candidates[fqdn] = struct{}{}
		}
	}
	if issuers, err := os.ReadDir(certsRoot); err == nil {
		for _, iss := range issuers {
			if !iss.IsDir() {
				continue
			}
			sites, err := os.ReadDir(filepath.Join(certsRoot, iss.Name()))
			if err != nil {
				continue
			}
			for _, site := range sites {
				if !site.IsDir() {
					continue
				}
				fqdn := normalizeDNSName(site.Name())
				if isPersonalDashboardFQDN(fqdn, zone) {
					candidates[fqdn] = struct{}{}
				}
			}
		}
	}

	var warnings []string
	for fqdn := range candidates {
		info := &localShareCertInfo{knownSerials: map[string]bool{}}
		for s := range dashHistory[fqdn] {
			info.knownSerials[s] = true
		}

		var readErr string
		foundLeaf := false
		issuers, err := os.ReadDir(certsRoot)
		if err != nil {
			if !os.IsNotExist(err) {
				readErr = err.Error()
			}
		} else {
			for _, iss := range issuers {
				if !iss.IsDir() {
					continue
				}
				siteDir := filepath.Join(certsRoot, iss.Name(), fqdn)
				entries, err := os.ReadDir(siteDir)
				if err != nil {
					if !os.IsNotExist(err) && readErr == "" {
						readErr = err.Error()
					}
					continue
				}
				for _, ent := range entries {
					if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".crt") {
						continue
					}
					certPath := filepath.Join(siteDir, ent.Name())
					serial, notBefore, rerr := readLeafCertMeta(certPath, fqdn)
					if rerr != nil {
						if readErr == "" {
							readErr = rerr.Error()
						}
						continue
					}
					foundLeaf = true
					info.knownSerials[serial] = true
					if !notBefore.IsZero() && notBefore.After(info.currentNotBefore) {
						info.currentNotBefore = notBefore.UTC()
					}
				}
			}
		}

		if len(info.knownSerials) > 0 {
			out[fqdn] = info
		}
		if !foundLeaf && (len(info.knownSerials) > 0 || readErr != "") {
			reason := "no local certificate file found"
			if readErr != "" {
				reason = readErr
			}
			scope := "checked hostname and issuer only"
			if len(info.knownSerials) > 0 {
				scope = "checked historical serials only; current leaf certificate could not be verified"
			}
			warnings = append(warnings, fmt.Sprintf("%s: local certs unreadable (%s); %s",
				penapi.SanitizeAPIErrorMsg(fqdn), penapi.SanitizeAPIErrorMsg(reason), scope))
		}
	}
	sort.Strings(warnings)
	return out, warnings
}

// localShareCertInfo holds verified local CertMagic certificate state for one
// share configured on this computer.
type localShareCertInfo struct {
	knownSerials     map[string]bool // current leaf cert(s) + issued-serials history
	currentNotBefore time.Time       // newest current leaf cert NotBefore (UTC)
}

// loadLocalShareCertInfo scans locally stored CertMagic certificates and
// append-only issued-serials history for shares configured on this device in
// zone. Any local share whose certificate files cannot be read (e.g. owned by
// another service user or missing) is reported explicitly in warnings
// rather than silently weakening verification.
func loadLocalShareCertInfo(zone, sharesDir string) (map[string]*localShareCertInfo, []string) {
	out := map[string]*localShareCertInfo{}
	var warnings []string
	if sharesDir == "" {
		return out, nil
	}
	suffix := "." + zone
	sharedACMEDir := filepath.Join(sharesDir, "acme")
	sharedCertsRoot := filepath.Join(sharedACMEDir, "certificates")
	sharedHistory := readIssuedSerialHistory(filepath.Join(sharedACMEDir, share.IssuedSerialsFilename))

	for _, dir := range state.AllSharesIn(sharesDir, zone) {
		sc, err := state.LoadShare(dir)
		if err != nil {
			continue
		}
		fqdn := normalizeDNSName(sc.FQDN())
		if fqdn == "" || !strings.HasSuffix(fqdn, suffix) || strings.HasPrefix(fqdn, "*.") {
			continue
		}
		info := &localShareCertInfo{knownSerials: map[string]bool{}}
		for s := range sharedHistory[fqdn] {
			info.knownSerials[s] = true
		}
		for s := range readIssuedSerialHistory(filepath.Join(dir, "acme", share.IssuedSerialsFilename))[fqdn] {
			info.knownSerials[s] = true
		}

		var readErr string
		foundLeaf := false
		certDirs := []string{
			sharedCertsRoot,
			filepath.Join(dir, "acme", "certificates"),
		}
		for _, root := range certDirs {
			issuers, err := os.ReadDir(root)
			if err != nil {
				if !os.IsNotExist(err) && readErr == "" {
					readErr = err.Error()
				}
				continue
			}
			for _, iss := range issuers {
				if !iss.IsDir() {
					continue
				}
				siteDir := filepath.Join(root, iss.Name(), fqdn)
				entries, err := os.ReadDir(siteDir)
				if err != nil {
					if !os.IsNotExist(err) && readErr == "" {
						readErr = err.Error()
					}
					continue
				}
				for _, ent := range entries {
					if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".crt") {
						continue
					}
					certPath := filepath.Join(siteDir, ent.Name())
					serial, notBefore, rerr := readLeafCertMeta(certPath, fqdn)
					if rerr != nil {
						if readErr == "" {
							readErr = rerr.Error()
						}
						continue
					}
					foundLeaf = true
					info.knownSerials[serial] = true
					if !notBefore.IsZero() && notBefore.After(info.currentNotBefore) {
						info.currentNotBefore = notBefore.UTC()
					}
				}
			}
		}

		if len(info.knownSerials) > 0 {
			out[fqdn] = info
		}
		if !foundLeaf {
			reason := "no local certificate file found"
			if readErr != "" {
				reason = readErr
			}
			scope := "checked hostname and issuer only"
			if len(info.knownSerials) > 0 {
				scope = "checked historical serials only; current leaf certificate could not be verified"
			}
			warnings = append(warnings, fmt.Sprintf("%s: local certs unreadable (%s); %s",
				penapi.SanitizeAPIErrorMsg(fqdn), penapi.SanitizeAPIErrorMsg(reason), scope))
		}
	}
	sort.Strings(warnings)
	return out, warnings
}

// loadLocalHostCertInfo scans locally stored CertMagic certificates and
// append-only issued-serials history under <hostsDir>/<zone>/acme for all
// hostnames (remote console and shares) configured in <hostsDir>/<zone>/pen.json.
func loadLocalHostCertInfo(zone, hostsDir string) (map[string]*localShareCertInfo, []string) {
	out := map[string]*localShareCertInfo{}
	if hostsDir == "" || zone == "" {
		return out, nil
	}
	pc, err := hostd.LoadPenConfig(hostsDir, zone)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, []string{fmt.Sprintf("hostd (%s): local server config unreadable (%s)",
			penapi.SanitizeAPIErrorMsg(zone), penapi.SanitizeAPIErrorMsg(err.Error()))}
	}
	if pc == nil {
		return out, nil
	}

	suffix := "." + zone
	fqdnSet := map[string]struct{}{}
	if pc.ConsoleEnabled && pc.ConsoleFQDN != "" {
		if fqdn := normalizeDNSName(pc.ConsoleFQDN); fqdn != "" && strings.HasSuffix(fqdn, suffix) && !strings.HasPrefix(fqdn, "*.") {
			fqdnSet[fqdn] = struct{}{}
		}
	}
	for _, sh := range pc.Shares {
		if fqdn := normalizeDNSName(sh.FQDN); fqdn != "" && strings.HasSuffix(fqdn, suffix) && !strings.HasPrefix(fqdn, "*.") {
			fqdnSet[fqdn] = struct{}{}
		}
	}
	if len(fqdnSet) == 0 {
		return out, nil
	}

	fqdns := make([]string, 0, len(fqdnSet))
	for fqdn := range fqdnSet {
		fqdns = append(fqdns, fqdn)
	}
	sort.Strings(fqdns)

	acmeDir, err := state.HostPenACMEDir(hostsDir, zone)
	if err != nil {
		return out, nil
	}
	certsRoot := filepath.Join(acmeDir, "certificates")
	hostHistory := readIssuedSerialHistory(filepath.Join(acmeDir, share.IssuedSerialsFilename))

	var warnings []string
	for _, fqdn := range fqdns {
		info := &localShareCertInfo{knownSerials: map[string]bool{}}
		for s := range hostHistory[fqdn] {
			info.knownSerials[s] = true
		}

		var readErr string
		foundLeaf := false
		issuers, err := os.ReadDir(certsRoot)
		if err != nil {
			if !os.IsNotExist(err) {
				readErr = err.Error()
			}
		} else {
			for _, iss := range issuers {
				if !iss.IsDir() {
					continue
				}
				siteDir := filepath.Join(certsRoot, iss.Name(), fqdn)
				entries, err := os.ReadDir(siteDir)
				if err != nil {
					if !os.IsNotExist(err) && readErr == "" {
						readErr = err.Error()
					}
					continue
				}
				for _, ent := range entries {
					if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".crt") {
						continue
					}
					certPath := filepath.Join(siteDir, ent.Name())
					serial, notBefore, rerr := readLeafCertMeta(certPath, fqdn)
					if rerr != nil {
						if readErr == "" {
							readErr = rerr.Error()
						}
						continue
					}
					foundLeaf = true
					info.knownSerials[serial] = true
					if !notBefore.IsZero() && notBefore.After(info.currentNotBefore) {
						info.currentNotBefore = notBefore.UTC()
					}
				}
			}
		}

		if len(info.knownSerials) > 0 {
			out[fqdn] = info
		}
		if !foundLeaf {
			reason := "no local certificate file found"
			if readErr != "" {
				reason = readErr
			}
			scope := "checked hostname and issuer only"
			if len(info.knownSerials) > 0 {
				scope = "checked historical serials only; current leaf certificate could not be verified"
			}
			warnings = append(warnings, fmt.Sprintf("%s: local certs unreadable (%s); %s",
				penapi.SanitizeAPIErrorMsg(fqdn), penapi.SanitizeAPIErrorMsg(reason), scope))
		}
	}
	sort.Strings(warnings)
	return out, warnings
}

func readIssuedSerialHistory(path string) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 2*1024*1024 {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		fqdn := normalizeDNSName(fields[0])
		serial := normalizeHexSerial(fields[1])
		if fqdn == "" || serial == "" {
			continue
		}
		if out[fqdn] == nil {
			out[fqdn] = map[string]bool{}
		}
		out[fqdn][serial] = true
	}
	return out
}

func readLeafCertMeta(certPath, wantFQDN string) (string, time.Time, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", time.Time{}, err
	}
	if len(raw) == 0 || len(raw) > 256*1024 {
		return "", time.Time{}, errors.New("certificate file empty or exceeds 256 KiB")
	}
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return "", time.Time{}, err
		}
		if cert.IsCA || cert.SerialNumber == nil {
			return "", time.Time{}, errors.New("first PEM block is not a leaf certificate")
		}
		if err := cert.VerifyHostname(wantFQDN); err != nil {
			return "", time.Time{}, err
		}
		s := normalizeHexSerial(cert.SerialNumber.Text(16))
		if s == "" {
			return "", time.Time{}, errors.New("empty certificate serial")
		}
		return s, cert.NotBefore.UTC(), nil
	}
	return "", time.Time{}, errors.New("no PEM certificate block found")
}

func normalizeHexSerial(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "0x")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ':' || c == '-' || c == ' ' {
			continue
		}
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			b.WriteByte(c)
			continue
		}
		return ""
	}
	clean := strings.TrimLeft(b.String(), "0")
	if clean == "" && b.Len() > 0 {
		return "0"
	}
	return clean
}

func normalizeDNSName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	return s
}
