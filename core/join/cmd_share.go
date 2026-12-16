package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/bridge"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// isShareLinkOrCodeArg reports whether raw looks like a server share link,
// short pen code (<pen>/<code>), or headless Pen Lock token (<pen>/<code>.<b64>).
func isShareLinkOrCodeArg(raw string) bool {
	trimmed := link.TrimMatchingQuotes(raw)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "://") || link.LooksLikePenCode(trimmed) {
		return true
	}
	if tok, err := penlock.ParseJoinToken(trimmed); err == nil {
		tok.Zeroize()
		return true
	}
	if prefix, _, ok := strings.Cut(trimmed, "."); ok && link.LooksLikePenCode(prefix) {
		return true
	}
	return false
}

// shareListJSONItem is the JSON shape emitted by `hogman share list --json`
// and reused in `hogman status --json`.
type shareListJSONItem struct {
	Kind    string   `json:"kind,omitempty"` // omitted/web for HTTPS shares, "port" for TCP/UDP port shares
	Name    string   `json:"name"`
	Zone    string   `json:"zone"`
	FQDN    string   `json:"fqdn,omitempty"`
	SubPen  string   `json:"subpen,omitempty"`
	URL     string   `json:"url,omitempty"`
	Proto   string   `json:"proto,omitempty"`
	Ports   []uint16 `json:"ports,omitempty"`
	Target  string   `json:"target"`
	Note    string   `json:"note,omitempty"`
	Private bool     `json:"private"`
	Running bool     `json:"running"`
}

// sealedShareDaemon is the narrow hostd.Daemon surface used by sealed
// `--state-dir` foreground share execution so CLI tests can substitute a fake.
type sealedShareDaemon interface {
	Start(ctx context.Context) error
	Status() hostd.DaemonStatus
	EnsureShare(ctx context.Context, zone string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error)
	Close() error
}

type shareRunner struct {
	ui                      *ui.UI
	hostsBase               func() string
	configBase              func() string
	verboseFn               func() bool
	ipcStatus               func(ctx context.Context, hostsBase string) (hostd.DaemonStatus, error)
	ipcAddShare             func(ctx context.Context, hostsBase, zone string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error)
	ipcStopShare            func(ctx context.Context, hostsBase, zone, fqdn string) error
	probeUpstreamTLS        func(ctx context.Context, target, serverName string, identityHeaders bool) (*share.UpstreamTLSProbeResult, error)
	openSealedDaemon        func(stateDir string, logger *slog.Logger) (sealedShareDaemon, error)
	waitSignal              func(ctx context.Context) error
	localEnsureServerDevice func(ctx context.Context, configBase, zone, nodePubHex, deviceLabel string) (attempted bool, err error)
	localSiteAttest         func(ctx context.Context, configBase, zone, fqdn, nodePubHex, deviceLabel, subPen string, private bool, requestedName string) (attempted bool, err error)
	localSiteUnshare        func(ctx context.Context, configBase, zone, fqdn string)
	ipcAddPortShare         func(ctx context.Context, hostsBase, zone string, spec cliPortShareSpec) (*cliPortShareAddResult, error)
	ipcStopPortShare        func(ctx context.Context, hostsBase, zone, name, subPen string) error
	ipcListPortShares       func(ctx context.Context, hostsBase string) ([]cliPenPortShares, error)
	localPortShareAttest    func(ctx context.Context, configBase, zone, name, subPen, proto string, ports []uint16, nodePubHex string, confirmPort bool) (attempted bool, err error)
	localPortShareUnshare   func(ctx context.Context, configBase, zone, name, subPen string)
}

func defaultShareRunner(u *ui.UI) *shareRunner {
	if u == nil {
		u = ui.Default()
	}
	return &shareRunner{
		ui:               u,
		hostsBase:        state.HostsBase,
		configBase:       state.ConfigBase,
		ipcStatus:        hostd.IPCStatus,
		ipcAddShare:      hostd.IPCAddShare,
		ipcStopShare:     hostd.IPCStopShare,
		probeUpstreamTLS: share.ProbeUpstreamTLS,
		openSealedDaemon: func(stateDir string, logger *slog.Logger) (sealedShareDaemon, error) {
			return hostd.NewDaemon(hostd.DaemonConfig{
				HostsBase: stateDir,
				Logger:    logger,
			})
		},
		waitSignal:              waitForShutdownSignal,
		localEnsureServerDevice: defaultLocalEnsureServerDevice,
		localSiteAttest:         defaultLocalSiteAttest,
		localSiteUnshare:        defaultLocalSiteUnshare,
		ipcAddPortShare:         defaultIPCAddPortShare,
		ipcStopPortShare:        defaultIPCStopPortShare,
		ipcListPortShares:       defaultLoadHostdPortShares,
		localPortShareAttest:    defaultLocalPortShareAttest,
		localPortShareUnshare:   defaultLocalPortShareUnshare,
	}
}

func (r *shareRunner) isVerbose() bool {
	if r != nil && r.verboseFn != nil {
		return r.verboseFn()
	}
	return platform.Verbose()
}

func (r *shareRunner) resolveSealedLogger() *slog.Logger {
	if r.isVerbose() || r.ui == nil || !r.ui.IsTerminal() {
		return fsutil.DaemonLogger()
	}
	return quietDaemonLogger(r.ui.ErrWriter())
}

var privateLabelRE = regexp.MustCompile(`^[a-z][a-z0-9]{11}$`)

func validateAutoAttestShareFQDN(fqdn, zone, subPen string, private bool, requestedName string) error {
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	normFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	normSubPen := strings.ToLower(strings.TrimSpace(subPen))
	if normZone == "" || normFQDN == "" {
		return errors.New("site fqdn and zone are required")
	}
	if normSubPen != "" {
		if err := penlock.ValidateSubPenSlug(normSubPen); err != nil {
			return err
		}
	}
	if err := penlock.ValidateSiteFQDNForOwner(normFQDN, normZone); err != nil {
		return err
	}
	suffix := "." + normZone
	if !strings.HasSuffix(normFQDN, suffix) || len(normFQDN) <= len(suffix) {
		return fmt.Errorf("site fqdn %q is not under zone %q", normFQDN, normZone)
	}
	label := strings.TrimSuffix(normFQDN, suffix)
	for _, part := range strings.Split(label, ".") {
		if strings.HasPrefix(part, "xn--") {
			return fmt.Errorf("punycode (xn--) label in %q is not allowed for automatic approval", normFQDN)
		}
	}
	if private {
		privLabel := label
		if normSubPen != "" {
			spSuffix := "." + normSubPen
			if !strings.HasSuffix(label, spSuffix) || len(label) <= len(spSuffix) {
				return fmt.Errorf("private sub-pen share fqdn %q must be under %s.%s", normFQDN, normSubPen, normZone)
			}
			privLabel = strings.TrimSuffix(label, spSuffix)
		}
		if !privateLabelRE.MatchString(privLabel) {
			return fmt.Errorf("private share fqdn %q must use a single 12-character random label", normFQDN)
		}
		return nil
	}
	if normSubPen != "" {
		if !strings.HasSuffix(label, "."+normSubPen) || strings.Count(label, ".") != 1 {
			return fmt.Errorf("sub-pen share fqdn %q must be a single label under %s.%s", normFQDN, normSubPen, normZone)
		}
	}
	wantName := strings.ToLower(strings.TrimSpace(requestedName))
	if wantName == "" || !strings.EqualFold(normFQDN, wantName+suffix) {
		return fmt.Errorf("share fqdn %q does not match requested name %q", normFQDN, wantName+suffix)
	}
	return nil
}

func buildLocalSiteAttestReq(zone, fqdn, nodePubHex, deviceLabel, subPen string, private bool, requestedName string) (agent.PenLockSiteAttestReq, error) {
	if err := validateAutoAttestShareFQDN(fqdn, zone, subPen, private, requestedName); err != nil {
		return agent.PenLockSiteAttestReq{}, err
	}
	ownerOverride := false
	return agent.PenLockSiteAttestReq{
		FQDN:               strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), "."),
		NodePubKeyHex:      strings.TrimSpace(nodePubHex),
		OwnerOverride:      &ownerOverride,
		ExpectedSubPen:     strings.ToLower(strings.TrimSpace(subPen)),
		DeviceLabel:        strings.TrimSpace(deviceLabel),
		EnsureServerDevice: true,
		RefuseRebind:       !private,
		RefuseAnyExisting:  private,
	}, nil
}

type penLockRPCCaller func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error

func defaultLocalEnsureServerDevice(ctx context.Context, configBase, zone, nodePubHex, deviceLabel string) (bool, error) {
	return localEnsureServerDeviceWithRPC(ctx, configBase, zone, nodePubHex, deviceLabel, agent.CallPenLockRPC)
}

func localEnsureServerDeviceWithRPC(ctx context.Context, configBase, zone, nodePubHex, deviceLabel string, rpcFn penLockRPCCaller) (bool, error) {
	if strings.TrimSpace(configBase) == "" || strings.TrimSpace(zone) == "" || strings.TrimSpace(nodePubHex) == "" {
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
	ensureCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var resp agent.PenLockEnsureLocalServerResp
	req := agent.PenLockEnsureLocalServerReq{
		NodePubKeyHex: strings.TrimSpace(nodePubHex),
		DeviceLabel:   strings.TrimSpace(deviceLabel),
	}
	if err := rpcFn(ensureCtx, penDir, penCfg, http.MethodPost, "/pen-lock/ensure-local-server", req, &resp); err != nil {
		return true, err
	}
	return true, nil
}

func defaultLocalSiteAttest(ctx context.Context, configBase, zone, fqdn, nodePubHex, deviceLabel, subPen string, private bool, requestedName string) (bool, error) {
	return localSiteAttestWithRPC(ctx, configBase, zone, fqdn, nodePubHex, deviceLabel, subPen, private, requestedName, agent.CallPenLockRPC)
}

func localSiteAttestWithRPC(ctx context.Context, configBase, zone, fqdn, nodePubHex, deviceLabel, subPen string, private bool, requestedName string, rpcFn penLockRPCCaller) (bool, error) {
	if strings.TrimSpace(configBase) == "" || strings.TrimSpace(zone) == "" || strings.TrimSpace(fqdn) == "" || strings.TrimSpace(nodePubHex) == "" {
		return false, nil
	}
	req, err := buildLocalSiteAttestReq(zone, fqdn, nodePubHex, deviceLabel, subPen, private, requestedName)
	if err != nil {
		return false, err
	}
	penDir := filepath.Join(configBase, zone)
	if _, err := os.Stat(filepath.Join(penDir, agent.PenLockIPCAddrFilename)); err != nil {
		return false, nil
	}
	penCfg, err := state.LoadAgentConfig(penDir)
	if err != nil || penCfg == nil {
		return false, nil
	}
	attestCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var resp agent.PenLockSiteAttestResp
	if err := rpcFn(attestCtx, penDir, penCfg, http.MethodPost, "/pen-lock/site-attest", req, &resp); err != nil {
		return true, err
	}
	return true, nil
}

func defaultLocalSiteUnshare(ctx context.Context, configBase, zone, fqdn string) {
	if strings.TrimSpace(configBase) == "" || strings.TrimSpace(zone) == "" || strings.TrimSpace(fqdn) == "" {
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
	unshareCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var resp agent.PenLockSiteUnshareResp
	_ = agent.CallPenLockRPC(unshareCtx, penDir, penCfg, http.MethodPost, "/pen-lock/site-unshare", agent.PenLockSiteUnshareReq{FQDN: fqdn}, &resp)
}

func loadPersistedHostdStatus(hostsBase string) (hostd.DaemonStatus, error) {
	ls, cfgs, err := hostd.LoadAllLifecycle(hostsBase)
	if err != nil {
		return hostd.DaemonStatus{}, err
	}
	zones := make([]string, 0, len(cfgs))
	for z := range cfgs {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	pens := make([]hostd.PenSummary, 0, len(zones))
	for _, z := range zones {
		c := cfgs[z]
		if c == nil {
			continue
		}
		shares := append([]hostd.ShareSpec(nil), c.Shares...)
		sort.Slice(shares, func(i, j int) bool { return shares[i].FQDN < shares[j].FQDN })
		pens = append(pens, hostd.PenSummary{
			Zone:           c.Zone,
			Running:        false,
			Primary:        ls != nil && ls.PrimaryPen == c.Zone,
			PenLocked:      c.PenLocked,
			OwnerMemberUID: c.OwnerMemberUID,
			ConsoleFQDN:    c.ConsoleFQDN,
			ConsoleEnabled: c.ConsoleEnabled,
			PendingConsole: c.PendingConsole,
			Shares:         shares,
		})
	}
	primaryPen := ""
	if ls != nil {
		primaryPen = ls.PrimaryPen
	}
	return hostd.DaemonStatus{
		Running:    false,
		PrimaryPen: primaryPen,
		Pens:       pens,
	}, nil
}

func (r *shareRunner) loadHostdStatus(ctx context.Context, hostsBase string) (hostd.DaemonStatus, bool, error) {
	if r.ipcStatus != nil {
		st, err := r.ipcStatus(ctx, hostsBase)
		if err == nil {
			return st, true, nil
		}
		if !errors.Is(err, hostd.ErrIPCUnavailable) {
			return hostd.DaemonStatus{}, false, err
		}
	}
	st, err := loadPersistedHostdStatus(hostsBase)
	if err != nil {
		return hostd.DaemonStatus{}, false, err
	}
	return st, false, nil
}

func resolveServerPenQuery(rawPen string) (string, error) {
	q := strings.TrimSpace(rawPen)
	if q == "" {
		q = strings.TrimSpace(os.Getenv("HOGMAN_PEN"))
	}
	if q == "" {
		return "", nil
	}
	clean, err := link.ValidatePenQuery(q)
	if err != nil {
		return "", usageErrorf("%v", err)
	}
	return clean, nil
}

func resolveServerPenSummary(pens []hostd.PenSummary, rawPen string) (*hostd.PenSummary, error) {
	q, err := resolveServerPenQuery(rawPen)
	if err != nil {
		return nil, err
	}
	if len(pens) == 0 {
		return nil, errorf("this computer isn't set up as a Hogman server yet.\n  Open Servers in your dashboard and run:\n    %s join --server <code>", cliBinaryName())
	}
	if q == "" {
		if len(pens) == 1 {
			p := pens[0]
			return &p, nil
		}
		zones := make([]string, len(pens))
		for i, p := range pens {
			zones[i] = p.Zone
		}
		return nil, errorf("this server is connected to multiple pens (%s); specify one with --pen <pen> or HOGMAN_PEN", strings.Join(zones, ", "))
	}
	var matches []hostd.PenSummary
	for _, p := range pens {
		if link.PenMatchesQuery(p.Zone, "", q) {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		zones := make([]string, len(pens))
		for i, p := range pens {
			zones[i] = p.Zone
		}
		return nil, errorf("no connected server pen matches %q (connected: %s)", q, strings.Join(zones, ", "))
	}
	if len(matches) > 1 {
		zones := make([]string, len(matches))
		for i, p := range matches {
			zones[i] = p.Zone
		}
		return nil, errorf("%q matches multiple connected server pens (%s); pass the full zone", q, strings.Join(zones, ", "))
	}
	p := matches[0]
	return &p, nil
}

func validateShareStartSpec(name, what string, o options) (hostd.ShareSpec, error) {
	var subPen string
	if strings.TrimSpace(o.subPen) != "" {
		if err := RejectSeedBearingArgv(o.subPen); err != nil {
			return hostd.ShareSpec{}, err
		}
		if mayContainSecretArg(o.subPen) {
			return hostd.ShareSpec{}, usageErrorf("invalid --subpen")
		}
		subPen = strings.ToLower(strings.TrimSpace(o.subPen))
		if err := penlock.ValidateSubPenSlug(subPen); err != nil {
			return hostd.ShareSpec{}, usageErrorf("invalid --subpen %q: %v", subPen, err)
		}
	}
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if o.privateName {
		if cleanName != "" {
			return hostd.ShareSpec{}, usageErrorf("cannot pass both a share name (%q) and --private-name", cleanName)
		}
	} else {
		if subPen != "" {
			cleanName = strings.TrimSuffix(cleanName, "."+subPen)
		}
		if !share.NameRE.MatchString(cleanName) || cleanName == "list" || cleanName == "stop" {
			return hostd.ShareSpec{}, errorf("%q can't be a name: use lowercase letters, digits and dashes, like blog or my-notes", cleanName)
		}
		if share.IsReservedName(cleanName) {
			return hostd.ShareSpec{}, errorf("%q is reserved by the network and can't be used as a share name", cleanName)
		}
		if subPen != "" {
			cleanName = cleanName + "." + subPen
		}
	}
	target, folder, err := share.ParseTarget(what)
	if err != nil {
		return hostd.ShareSpec{}, err
	}
	if o.identityHeaders {
		if err := share.ValidateIdentityTarget(target, folder); err != nil {
			return hostd.ShareSpec{}, err
		}
	}
	uh := strings.TrimSpace(o.upstreamHost)
	if uh != "" {
		if folder || !strings.HasPrefix(target, "unix://") {
			return hostd.ShareSpec{}, errorf("--upstream-host is only supported for unix:// share targets")
		}
		if strings.ContainsAny(uh, " \t\r\n/\\@") || strings.Contains(uh, "://") {
			return hostd.ShareSpec{}, errorf("invalid --upstream-host %q (expected a bare hostname or host:port)", uh)
		}
	}
	hasPin := o.upstreamCertSHA256 != ""
	hasCA := o.upstreamCA != ""
	hasSNI := o.upstreamServerName != ""
	var caPEM string
	if hasPin || hasCA || hasSNI {
		if folder || !strings.HasPrefix(target, "https://") {
			return hostd.ShareSpec{}, errorf("upstream TLS options (--upstream-cert-sha256, --upstream-ca, --upstream-servername) are only supported for https:// share targets")
		}
		if hasPin && hasCA {
			return hostd.ShareSpec{}, errorf("--upstream-cert-sha256 and --upstream-ca are mutually exclusive; specify only one trust anchor")
		}
		if hasCA {
			var caErr error
			caPEM, caErr = share.LoadUpstreamCAPEMFile(o.upstreamCA)
			if caErr != nil {
				return hostd.ShareSpec{}, caErr
			}
		}
	}
	normPin, normCA, normSNI, err := share.ValidateUpstreamTLSOptions(target, folder, o.upstreamCertSHA256, caPEM, o.upstreamServerName)
	if err != nil {
		return hostd.ShareSpec{}, err
	}
	return hostd.ShareSpec{
		Name:               cleanName,
		SubPen:             subPen,
		Target:             target,
		Folder:             folder,
		Private:            o.privateName,
		Note:               strings.TrimSpace(o.note),
		UpstreamHost:       uh,
		IdentityHeaders:    o.identityHeaders,
		UpstreamCertSHA256: normPin,
		UpstreamCAPEM:      normCA,
		UpstreamServerName: normSNI,
	}, nil
}

func sanitizeCertDisplayText(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (r *shareRunner) resolveUpstreamTLSTOFU(ctx context.Context, spec *hostd.ShareSpec) error {
	if spec == nil || spec.Folder || !strings.HasPrefix(spec.Target, "https://") {
		return nil
	}
	if spec.UpstreamCertSHA256 != "" || spec.UpstreamCAPEM != "" {
		return nil
	}
	probeFn := r.probeUpstreamTLS
	if probeFn == nil {
		probeFn = share.ProbeUpstreamTLS
	}
	res, err := probeFn(ctx, spec.Target, spec.UpstreamServerName, spec.IdentityHeaders)
	if err != nil {
		return err
	}
	if res == nil || res.Trusted || res.Unreachable || !res.UntrustedCert {
		return nil
	}
	pin, err := share.NormalizeUpstreamCertSHA256(res.SPKISHA256)
	if err != nil {
		return errorf("upstream %s presented an untrusted TLS certificate with an invalid public key fingerprint: %v", spec.Target, err)
	}
	reason := sanitizeCertDisplayText(strings.TrimSpace(res.VerifyErr))
	if reason == "" {
		reason = "certificate is not trusted by system roots"
	}
	// Never pin silently without an interactive terminal — even if --yes is passed.
	if r.ui == nil || !r.ui.IsTerminal() {
		return errorf("upstream %s presented an untrusted TLS certificate (%s, leaf SPKI SHA-256: %s). Refusing to pin without an interactive terminal; pass --upstream-cert-sha256 %s or --upstream-ca <ca.pem> explicitly.",
			spec.Target, reason, pin, pin)
	}

	var sans []string
	for _, d := range res.DNSNames {
		if clean := sanitizeCertDisplayText(strings.TrimSpace(d)); clean != "" {
			sans = append(sans, clean)
		}
	}
	for _, ip := range res.IPAddresses {
		if clean := sanitizeCertDisplayText(strings.TrimSpace(ip)); clean != "" {
			sans = append(sans, clean)
		}
	}
	sanLine := "(none)"
	if len(sans) > 0 {
		sanLine = strings.Join(sans, ", ")
	}
	subject := sanitizeCertDisplayText(strings.TrimSpace(res.Subject))
	if subject == "" {
		subject = "(empty)"
	}
	issuer := sanitizeCertDisplayText(strings.TrimSpace(res.Issuer))
	if issuer == "" {
		issuer = "(empty)"
	}
	validity := "unknown"
	if !res.NotBefore.IsZero() || !res.NotAfter.IsZero() {
		validity = fmt.Sprintf("%s to %s", res.NotBefore.UTC().Format(time.RFC3339), res.NotAfter.UTC().Format(time.RFC3339))
		if res.Expired {
			validity += " [EXPIRED]"
		}
	}

	r.ui.Say("\nUpstream HTTPS certificate is not trusted by system roots:")
	r.ui.Say("  Target:       %s", spec.Target)
	if ip := sanitizeCertDisplayText(strings.TrimSpace(res.RemoteIP)); ip != "" {
		r.ui.Say("  Resolved IP:  %s", ip)
	}
	r.ui.Say("  Subject:      %s", subject)
	r.ui.Say("  Issuer:       %s", issuer)
	r.ui.Say("  SANs:         %s", sanLine)
	r.ui.Say("  Valid:        %s", validity)
	r.ui.Say("  Reason:       %s", reason)
	r.ui.Say("  SPKI SHA-256: sha256:%s", pin)
	r.ui.Say("")

	// Confirmation defaults to No and is NEVER bypassed by --yes.
	if !r.ui.Confirm("Trust and pin this certificate's public key (SPKI SHA-256) for this share?") {
		return errorf("aborted: upstream certificate was not pinned")
	}

	normPin, _, _, verr := share.ValidateUpstreamTLSOptions(spec.Target, spec.Folder, pin, "", spec.UpstreamServerName)
	if verr != nil {
		return verr
	}
	spec.UpstreamCertSHA256 = normPin
	return nil
}

func (r *shareRunner) start(ctx context.Context, name, what string, o options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if isPortShareTargetSpec(what) {
		return r.startPortShare(ctx, name, what, o)
	}
	spec, err := validateShareStartSpec(name, what, o)
	if err != nil {
		return err
	}
	if strings.TrimSpace(o.stateDir) != "" {
		return r.startSealed(ctx, spec, o)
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

	if err := r.resolveUpstreamTLSTOFU(ctx, &spec); err != nil {
		return err
	}

	if spec.IdentityHeaders {
		if warn := share.FormatIdentityTCPWarning(spec.Target); warn != "" {
			r.ui.Say("\n⚠ Warning: %s", warn)
		}
	}

	// On a Pen-Lock-enabled shares-only (--no-console) server running on the
	// same machine as the personal agent, sign Layer 1 NKS + KindServer before
	// ipcAddShare claims POST /api/names and requests ACME certificates so
	// freshly enrolled PendingNKS servers never hit 403 (HGA-006).
	if targetPen.PenLocked && !targetPen.ConsoleEnabled && !targetPen.PendingConsole && targetPen.NodePubKeyHex != "" && r.localEnsureServerDevice != nil {
		attempted, aerr := r.localEnsureServerDevice(ctx, r.configBase(), targetPen.Zone, targetPen.NodePubKeyHex, "")
		if attempted && aerr != nil && r.isVerbose() {
			r.ui.Note("Pen Lock could not automatically approve local server %s (%v); continuing.", targetPen.Zone, aerr)
		}
	}

	res, err := r.ipcAddShare(ctx, hostsBase, targetPen.Zone, spec)
	if err != nil {
		if errors.Is(err, hostd.ErrIPCUnavailable) {
			return errorf("host daemon is not running; run '%s start' first", cliBinaryName())
		}
		if errors.Is(err, hostd.ErrShareAlreadyExists) {
			displayName := spec.Name
			if displayName == "" {
				displayName = spec.FQDN
			}
			return errorf("%s.%s is already being shared from this computer. Stop it first: %s share stop %s", displayName, targetPen.Zone, cliBinaryName(), displayName)
		}
		return errorf("could not start share: %v", err)
	}

	pending := res.PendingSiteApproval
	if pending != nil {
		if pending.FQDN != "" && !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(pending.FQDN), "."), strings.TrimSuffix(strings.TrimSpace(res.Share.FQDN), ".")) {
			return errorf("refusing automatic Pen Lock approval: pending site FQDN %q does not match share FQDN %q", pending.FQDN, res.Share.FQDN)
		}
		if verr := validateAutoAttestShareFQDN(res.Share.FQDN, targetPen.Zone, spec.SubPen, spec.Private, spec.Name); verr != nil {
			return errorf("refusing automatic Pen Lock approval for unexpected share FQDN %q: %v", res.Share.FQDN, verr)
		}
		if r.localSiteAttest != nil {
			attempted, aerr := r.localSiteAttest(ctx, r.configBase(), targetPen.Zone, res.Share.FQDN, pending.NodePubKeyHex, res.Share.Name, spec.SubPen, spec.Private, spec.Name)
			if attempted && aerr == nil {
				pending = nil
			} else if attempted && aerr != nil && r.isVerbose() {
				r.ui.Note("Pen Lock could not automatically approve %s (%v); approve manually below.", res.Share.FQDN, aerr)
			}
		}
	}

	r.printShareStarted(targetPen.Zone, res.Share, pending)
	return nil
}

func (r *shareRunner) startSealed(ctx context.Context, spec hostd.ShareSpec, o options) error {
	stateDir, err := filepath.Abs(strings.TrimSpace(o.stateDir))
	if err != nil {
		return errorf("invalid --state-dir %q: %v", o.stateDir, err)
	}
	unlock, err := fsutil.AcquireFileLock(stateDir, hostd.IPCLockFilename)
	if err != nil {
		return errorf("state directory %s is already in use by another hogman process: %v", stateDir, err)
	}
	defer unlock()

	persisted, err := loadPersistedHostdStatus(stateDir)
	if err != nil {
		return errorf("could not load server state in %s: %v", stateDir, err)
	}
	if len(persisted.Pens) == 0 {
		return errorf("state directory %s is not enrolled yet. Enroll once with a server setup code:\n  %s join --server --no-console --no-service --enroll-only --state-dir %s --link-stdin",
			stateDir, cliBinaryName(), stateDir)
	}
	targetPen, err := resolveServerPenSummary(persisted.Pens, o.pen)
	if err != nil {
		return err
	}

	if ca := strings.TrimSpace(o.controlCA); ca != "" {
		pemText := ca
		if !strings.Contains(ca, "-----BEGIN ") {
			b, rerr := os.ReadFile(ca)
			if rerr != nil {
				return errorf("--control-ca: %v", rerr)
			}
			pemText = string(b)
		}
		(&state.AgentConfig{Zone: targetPen.Zone, ControlCA: pemText}).TrustControlCA()
	}

	if !o.noteSet {
		spec.Note = existingShareNote(targetPen, spec)
	}

	if err := r.resolveUpstreamTLSTOFU(ctx, &spec); err != nil {
		return err
	}

	if spec.IdentityHeaders {
		if warn := share.FormatIdentityTCPWarning(spec.Target); warn != "" {
			r.ui.Say("\n⚠ Warning: %s", warn)
		}
	}

	d, err := r.openSealedDaemon(stateDir, r.resolveSealedLogger())
	if err != nil {
		return errorf("could not open sealed host daemon state in %s: %v", stateDir, err)
	}
	defer func() { _ = d.Close() }()

	if err := d.Start(ctx); err != nil {
		return errorf("could not start sealed host daemon: %v", err)
	}
	res, err := d.EnsureShare(ctx, targetPen.Zone, spec)
	if err != nil {
		return errorf("could not start share in %s: %v", stateDir, err)
	}

	r.printShareStarted(targetPen.Zone, res.Share, res.PendingSiteApproval)

	waitFn := r.waitSignal
	if waitFn == nil {
		waitFn = waitForShutdownSignal
	}
	if err := waitFn(ctx); err != nil {
		return err
	}
	r.ui.Note("Shutting down sealed host daemon…")
	return d.Close()
}

func existingShareNote(pen *hostd.PenSummary, spec hostd.ShareSpec) string {
	if pen == nil {
		return ""
	}
	if !spec.Private {
		wantFQDN := spec.Name + "." + pen.Zone
		for _, sh := range pen.Shares {
			if strings.EqualFold(sh.FQDN, wantFQDN) {
				return sh.Note
			}
		}
		return ""
	}
	var priv []hostd.ShareSpec
	for _, sh := range pen.Shares {
		if sh.Private {
			priv = append(priv, sh)
		}
	}
	if len(priv) == 1 {
		return priv[0].Note
	}
	return ""
}

func (r *shareRunner) printShareStarted(zone string, sh hostd.ShareSpec, pending *hostd.PendingSiteApproval) {
	r.ui.Say("✓ https://%s is up -> %s", sh.FQDN, sh.Target)
	if sh.Private {
		r.ui.Say("  %s", share.FormatPrivateNameNotice(sh.FQDN))
		if sh.Note == "" {
			r.ui.Say("  %s", share.FormatPrivateNoteTip())
		}
	}
	if pending != nil {
		printPendingSiteApproval(r.ui, zone, pending, r.isVerbose())
	}
}

func printPendingSiteApproval(u *ui.UI, zone string, pending *hostd.PendingSiteApproval, verbose bool) {
	if u == nil || pending == nil {
		return
	}
	if !verbose {
		if pending.SiteSAS != "" {
			u.Say("\n  Verification code:  %s", u.HighlightSAS(pending.SiteSAS))
		}
		if zone != "" {
			u.Say("\nNext: Approve this site in your Hogman dashboard (verify the code matches):")
			u.Say("  Open Dashboard from the Hogman browser extension, or visit https://home.%s/", zone)
		} else {
			u.Say("\nNext: Approve this site in your Hogman dashboard on your main computer (verify the code matches).")
		}
		return
	}

	if pending.SiteSAS != "" {
		u.Say("\n  Verification code:  %s", u.HighlightSAS(pending.SiteSAS))
	}
	nodeKey := ""
	if pending.NodePubKeyHex != "" {
		nodeKey = "nodekey:" + pending.NodePubKeyHex
		u.Say("  Machine key:        %s", nodeKey)
	}
	bin := cliBinaryName()
	penFlag := ""
	if pen := link.ShortPenLabel(zone); pen != "" {
		penFlag = " --pen " + pen
	}
	u.Say("\nNext — approve this site on your main computer (verify the 6-digit code above matches):")
	if zone != "" {
		u.Say("\n  Option 1 (recommended): Approve in your Hogman dashboard:")
		u.Say("    Open Dashboard from the Hogman browser extension, or visit https://home.%s/", zone)
	}
	if nodeKey != "" {
		u.Say("\n  Option 2 (CLI): Run this command on your main computer:")
		u.Say("    %s sites approve%s %s %s", bin, penFlag, pending.FQDN, nodeKey)
	}
}

func userSharesForPen(p hostd.PenSummary) []hostd.ShareSpec {
	out := make([]hostd.ShareSpec, 0, len(p.Shares))
	for _, sh := range p.Shares {
		if p.ConsoleFQDN != "" && strings.EqualFold(sh.FQDN, p.ConsoleFQDN) {
			continue
		}
		out = append(out, sh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FQDN < out[j].FQDN })
	return out
}

func shareNameFromSpec(sh hostd.ShareSpec, zone string) string {
	if n := strings.TrimSpace(sh.Name); n != "" {
		return n
	}
	return strings.TrimSuffix(sh.FQDN, "."+zone)
}

func collectShareListItems(st hostd.DaemonStatus, penFilter string) ([]shareListJSONItem, []hostd.PenSummary) {
	items := make([]shareListJSONItem, 0)
	matchedPens := make([]hostd.PenSummary, 0, len(st.Pens))
	for _, p := range st.Pens {
		if penFilter != "" && !link.PenMatchesQuery(p.Zone, "", penFilter) {
			continue
		}
		matchedPens = append(matchedPens, p)
		for _, sh := range userSharesForPen(p) {
			name := shareNameFromSpec(sh, p.Zone)
			items = append(items, shareListJSONItem{
				Name:    name,
				Zone:    p.Zone,
				FQDN:    sh.FQDN,
				SubPen:  sh.SubPen,
				URL:     "https://" + sh.FQDN,
				Target:  sh.Target,
				Note:    sh.Note,
				Private: sh.Private,
				Running: p.Running,
			})
		}
	}
	return items, matchedPens
}

func formatShareListHuman(w io.Writer, pens []hostd.PenSummary) {
	if w == nil {
		w = os.Stdout
	}
	firstGroup := true
	for _, p := range pens {
		shares := userSharesForPen(p)
		if len(shares) == 0 {
			continue
		}
		if !firstGroup {
			fmt.Fprintln(w)
		}
		firstGroup = false
		stateLabel := "server stopped"
		if p.Running {
			stateLabel = "server running"
		}
		fmt.Fprintf(w, "%s (%s)\n", p.Zone, stateLabel)

		nameWidth := 0
		for _, sh := range shares {
			n := len(shareNameFromSpec(sh, p.Zone))
			if n > nameWidth {
				nameWidth = n
			}
		}
		if nameWidth < 6 {
			nameWidth = 6
		}
		if nameWidth > 16 {
			nameWidth = 16
		}
		indent := strings.Repeat(" ", nameWidth)
		for _, sh := range shares {
			name := shareNameFromSpec(sh, p.Zone)
			fmt.Fprintf(w, "  %-*s  https://%s\n", nameWidth, name, sh.FQDN)
			targetLine := "-> " + sh.Target
			if sh.Note != "" {
				targetLine += "  (" + sh.Note + ")"
			}
			fmt.Fprintf(w, "  %s  %s\n", indent, targetLine)
		}
	}
}

func (r *shareRunner) list(ctx context.Context, rawPen string, asJSON bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	penFilter, err := resolveServerPenQuery(rawPen)
	if err != nil {
		return err
	}
	st, _, err := r.loadHostdStatus(ctx, r.hostsBase())
	if err != nil {
		return errorf("could not read server shares: %v", err)
	}
	items, matchedPens := collectShareListItems(st, penFilter)
	var portSharesByZone map[string][]cliPortShareSpec
	loadPS := r.ipcListPortShares
	if loadPS == nil {
		loadPS = defaultLoadHostdPortShares
	}
	if psPens, pErr := loadPS(ctx, r.hostsBase()); pErr == nil {
		portSharesByZone = make(map[string][]cliPortShareSpec)
		for _, pp := range psPens {
			if penFilter != "" && !link.PenMatchesQuery(pp.Zone, "", penFilter) {
				continue
			}
			if len(pp.PortShares) == 0 {
				continue
			}
			portSharesByZone[pp.Zone] = append(portSharesByZone[pp.Zone], pp.PortShares...)
			for _, ps := range pp.PortShares {
				items = append(items, shareListJSONItem{
					Kind:    "port",
					Name:    ps.Name,
					Zone:    pp.Zone,
					SubPen:  ps.SubPen,
					Proto:   ps.Proto,
					Ports:   ps.Ports,
					Target:  portshare.FormatTargetSpec(ps.Proto, ps.Ports),
					Note:    ps.Note,
					Running: pp.Running,
				})
			}
		}
	}
	if asJSON {
		return r.ui.WriteJSON(items)
	}
	bin := cliBinaryName()
	if len(st.Pens) == 0 {
		r.ui.Say("Nothing shared from this computer yet.")
		r.ui.Say("  Connect as a server with '%s join --server <code>', then run '%s share <name> <target>'.", bin, bin)
		return nil
	}
	if len(items) == 0 {
		if penFilter != "" && len(matchedPens) == 0 {
			r.ui.Say("No server pen matching %q on this computer.", penFilter)
			return nil
		}
		r.ui.Say("Nothing shared from this computer yet.")
		r.ui.Say("  Share a port, URL, or folder with: %s share <name> <target>", bin)
		return nil
	}
	formatShareListHuman(r.ui.OutWriter(), matchedPens)
	for _, p := range matchedPens {
		psList := portSharesByZone[p.Zone]
		if len(psList) == 0 {
			continue
		}
		fmt.Fprintf(r.ui.OutWriter(), "\n%s (games & ports)\n", p.Zone)
		for _, ps := range psList {
			scope := ""
			if ps.SubPen != "" {
				scope = " [" + ps.SubPen + "]"
			}
			note := ""
			if cleanNote := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.Note)); cleanNote != "" {
				note = "  (" + cleanNote + ")"
			}
			fmt.Fprintf(r.ui.OutWriter(), "  %-16s  %s%s%s\n", ps.Name, portshare.FormatTargetSpec(ps.Proto, ps.Ports), scope, note)
		}
	}
	return nil
}

func resolveStopTarget(pens []hostd.PenSummary, name, rawPen, rawSubPen string) (zone, targetFQDN string, err error) {
	cleanArg := strings.ToLower(strings.TrimSpace(name))
	cleanArg = strings.TrimPrefix(cleanArg, "https://")
	cleanArg = strings.TrimPrefix(cleanArg, "http://")
	if idx := strings.IndexByte(cleanArg, '/'); idx >= 0 {
		cleanArg = cleanArg[:idx]
	}
	cleanArg = strings.TrimSuffix(cleanArg, ".")
	if cleanArg == "" {
		return "", "", usageErrorf("usage: %s share stop <name> [--pen ZONE] [--subpen SLUG] [--force]", cliBinaryName())
	}
	var subPen string
	if strings.TrimSpace(rawSubPen) != "" {
		if err := RejectSeedBearingArgv(rawSubPen); err != nil {
			return "", "", err
		}
		if mayContainSecretArg(rawSubPen) {
			return "", "", usageErrorf("invalid --subpen")
		}
		subPen = strings.ToLower(strings.TrimSpace(rawSubPen))
		if err := penlock.ValidateSubPenSlug(subPen); err != nil {
			return "", "", usageErrorf("invalid --subpen %q: %v", subPen, err)
		}
	}
	q, err := resolveServerPenQuery(rawPen)
	if err != nil {
		return "", "", err
	}
	if len(pens) == 0 {
		return "", "", errorf("this computer isn't set up as a Hogman server yet")
	}
	qualifyForZone := func(arg, z string) (string, error) {
		normZ := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		fqdn := arg
		if subPen != "" {
			if strings.HasSuffix(fqdn, "."+normZ) {
				rel := strings.TrimSuffix(fqdn, "."+normZ)
				if !strings.HasSuffix(rel, "."+subPen) || strings.Count(rel, ".") != 1 {
					return "", usageErrorf("share %q does not belong to sub-pen %q", arg, subPen)
				}
			} else if strings.Contains(fqdn, ".") {
				if !strings.HasSuffix(fqdn, "."+subPen) || strings.Count(fqdn, ".") != 1 {
					return "", usageErrorf("share %q does not belong to sub-pen %q", arg, subPen)
				}
			} else {
				fqdn = fqdn + "." + subPen
			}
		}
		if fqdn != normZ && !strings.HasSuffix(fqdn, "."+normZ) {
			fqdn = fqdn + "." + normZ
		}
		return fqdn, nil
	}
	if q != "" || len(pens) == 1 {
		p, err := resolveServerPenSummary(pens, q)
		if err != nil {
			return "", "", err
		}
		fqdn, err := qualifyForZone(cleanArg, p.Zone)
		if err != nil {
			return "", "", err
		}
		return p.Zone, fqdn, nil
	}

	// Multiple server pens and no --pen / HOGMAN_PEN: match <name> across pens if unambiguous.
	type hit struct {
		zone string
		fqdn string
	}
	var hits []hit
	var firstSubPenErr error
	for _, p := range pens {
		candFQDN, qerr := qualifyForZone(cleanArg, p.Zone)
		if qerr != nil {
			normZ := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Zone), "."))
			if strings.HasSuffix(cleanArg, "."+normZ) {
				return "", "", qerr
			}
			if firstSubPenErr == nil {
				firstSubPenErr = qerr
			}
			continue
		}
		if p.ConsoleEnabled && p.ConsoleFQDN != "" && strings.EqualFold(p.ConsoleFQDN, candFQDN) {
			hits = append(hits, hit{zone: p.Zone, fqdn: p.ConsoleFQDN})
			continue
		}
		for _, sh := range p.Shares {
			if strings.EqualFold(sh.FQDN, candFQDN) ||
				(subPen == "" && strings.EqualFold(shareNameFromSpec(sh, p.Zone), cleanArg)) {
				hits = append(hits, hit{zone: p.Zone, fqdn: sh.FQDN})
				break
			}
		}
	}
	if len(hits) == 0 && firstSubPenErr != nil {
		return "", "", firstSubPenErr
	}
	if len(hits) == 1 {
		return hits[0].zone, hits[0].fqdn, nil
	}
	if len(hits) > 1 {
		zones := make([]string, len(hits))
		for i, h := range hits {
			zones[i] = h.zone
		}
		return "", "", errorf("%q is shared on more than one pen (%s); pass --pen <zone>", name, strings.Join(zones, ", "))
	}
	zones := make([]string, len(pens))
	for i, p := range pens {
		zones[i] = p.Zone
	}
	return "", "", errorf("no share named %q on this computer (connected server pens: %s)", name, strings.Join(zones, ", "))
}

func stopShareOfflineForce(hostsBase, zone, targetFQDN string) error {
	penCfg, err := hostd.LoadPenConfig(hostsBase, zone)
	if err != nil {
		return errorf("could not load server pen config for %s: %v", zone, err)
	}
	if penCfg.ConsoleEnabled && penCfg.ConsoleFQDN != "" && strings.EqualFold(penCfg.ConsoleFQDN, targetFQDN) {
		return errorf("cannot stop %s: it is this server's remote machine console route (disconnect the pen with '%s leave --server %s' instead)", targetFQDN, cliBinaryName(), zone)
	}
	filtered := make([]hostd.ShareSpec, 0, len(penCfg.Shares))
	found := false
	for _, sh := range penCfg.Shares {
		if strings.EqualFold(sh.FQDN, targetFQDN) {
			found = true
			continue
		}
		filtered = append(filtered, sh)
	}
	if !found {
		return errorf("no share named %q on %s", strings.TrimSuffix(targetFQDN, "."+zone), zone)
	}
	penCfg.Shares = filtered
	if err := hostd.SavePenConfig(hostsBase, penCfg); err != nil {
		return errorf("could not save server pen config for %s: %v", zone, err)
	}
	if acmeDir, err := state.HostPenACMEDir(hostsBase, zone); err == nil {
		_ = share.PurgeCachedShareCert(acmeDir, targetFQDN)
	}
	return nil
}

func (r *shareRunner) stop(ctx context.Context, name string, o options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hostsBase := r.hostsBase()
	if psZone, psMatch, psErr := r.findMatchingPortShare(ctx, hostsBase, name, o.pen, o.subPen); psErr != nil {
		return psErr
	} else if psMatch != nil {
		stopFn := r.ipcStopPortShare
		if stopFn == nil {
			stopFn = defaultIPCStopPortShare
		}
		if err := stopFn(ctx, hostsBase, psZone, psMatch.Name, psMatch.SubPen); err != nil {
			if errors.Is(err, hostd.ErrIPCUnavailable) {
				return errorf("host daemon is not running; run '%s start' first", cliBinaryName())
			}
			return errorf("could not stop port share %s: %v", psMatch.Name, err)
		}
		if r.localPortShareUnshare != nil {
			r.localPortShareUnshare(ctx, r.configBase(), psZone, psMatch.Name, psMatch.SubPen)
		}
		r.ui.Say("✓ Port share %s (%s) is down.", psMatch.Name, portshare.FormatTargetSpec(psMatch.Proto, psMatch.Ports))
		return nil
	}
	st, _, err := r.loadHostdStatus(ctx, hostsBase)
	if err != nil {
		return errorf("could not read server state: %v", err)
	}
	zone, targetFQDN, err := resolveStopTarget(st.Pens, name, o.pen, o.subPen)
	if err != nil {
		return err
	}

	err = r.ipcStopShare(ctx, hostsBase, zone, targetFQDN)
	if err == nil {
		if r.localSiteUnshare != nil {
			r.localSiteUnshare(ctx, r.configBase(), zone, targetFQDN)
		}
		r.ui.Say("✓ https://%s is down.", targetFQDN)
		return nil
	}
	if errors.Is(err, hostd.ErrCannotStopConsoleRoute) {
		return errorf("cannot stop %s: it is this server's remote machine console route (disconnect the pen with '%s leave --server %s' instead)", targetFQDN, cliBinaryName(), zone)
	}
	if errors.Is(err, hostd.ErrShareNotFound) {
		return errorf("no share named %q on %s", name, zone)
	}
	if errors.Is(err, hostd.ErrIPCUnavailable) {
		if !o.force {
			return errorf("host daemon is not running; run '%s start' first (or pass --force to remove it locally)", cliBinaryName())
		}
		if ferr := stopShareOfflineForce(hostsBase, zone, targetFQDN); ferr != nil {
			return ferr
		}
		if r.localSiteUnshare != nil {
			r.localSiteUnshare(ctx, r.configBase(), zone, targetFQDN)
		}
		r.ui.Say("✓ Removed https://%s locally (host daemon was stopped).", targetFQDN)
		return nil
	}
	return errorf("could not stop share %s: %v", targetFQDN, err)
}

func shareCodeRemovedUsageError(privateName bool) error {
	bin := cliBinaryName()
	if privateName {
		return usageErrorf("passing a server link or --code to '%s share' is no longer supported.\n  Connect this computer as a server first:\n    %s join --server <code>\n  Then run:\n    %s share --private-name <target>", bin, bin, bin)
	}
	return usageErrorf("passing a server link or --code to '%s share' is no longer supported.\n  Connect this computer as a server first:\n    %s join --server <code>\n  Then run:\n    %s share <name> <target>", bin, bin, bin)
}

func newShareCmd(h cliHandlers, o *options) *cobra.Command {
	bin := cliBinaryName()
	var goneShareCode string
	shareC := &cobra.Command{
		Use:   "share <name> <target>",
		Short: "Put a port, local URL, or folder on a connected server pen over HTTPS",
		Long:  share.Usage,
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			o.noteSet = cmd.Flags().Changed("note")
			// M-5: reject seed-bearing Pen Lock tokens or disallowed seed URLs in CLI argv
			// before any usage error can interpolate args.
			if goneShareCode != "" {
				if err := RejectSeedBearingArgv(goneShareCode); err != nil {
					return err
				}
			}
			for _, arg := range args {
				if err := RejectSeedBearingArgv(arg); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("code") || goneShareCode != "" {
				return shareCodeRemovedUsageError(o.privateName)
			}
			if o.privateName {
				if len(args) == 2 && isShareLinkOrCodeArg(args[1]) {
					return shareCodeRemovedUsageError(true)
				}
				if len(args) == 3 && isShareLinkOrCodeArg(args[2]) {
					return shareCodeRemovedUsageError(true)
				}
				if len(args) == 2 {
					if mayContainSecretArg(args[0]) || mayContainSecretArg(args[1]) {
						return usageErrorf("cannot pass both a share name and --private-name; use: %s share --private-name <target> [--note \"Label\"]", bin)
					}
					return usageErrorf("cannot pass both a share name (%q) and --private-name; use: %s share --private-name %s [--note %q]", args[0], bin, args[1], args[0])
				}
				if len(args) != 1 {
					return usageErrorf("usage: %s share --private-name <target> [--pen ZONE] [--note \"Label\"]\n  (run '%s share --help' for more)", bin, bin)
				}
				return h.shareStart(cmdContext(cmd), "", args[0], *o)
			}
			if len(args) == 3 && isShareLinkOrCodeArg(args[2]) {
				return shareCodeRemovedUsageError(false)
			}
			if len(args) != 2 {
				return usageErrorf("usage: %s share <name> <target> [--pen ZONE] [--note TEXT]\n  (run '%s share --help' for more)", bin, bin)
			}
			return h.shareStart(cmdContext(cmd), args[0], args[1], *o)
		},
	}
	shareC.Flags().BoolVar(&o.privateName, "private-name", false, "use a random hostname so the friendly name stays inside the pen (pair with --note \"Label\" for the portal directory). Does not hide the pen name, site count, or issuance/renewal timing in certificate logs, and does not change certificate caps.")
	shareC.Flags().StringVar(&o.note, "note", "", "short one-line description shown on the pen's home page (--note \"\" clears it)")
	shareC.Flags().StringVar(&o.pen, "pen", "", "which connected server pen (short name or full zone; or set HOGMAN_PEN)")
	shareC.Flags().StringVar(&o.subPen, "subpen", "", "share inside a specific sub-pen slug (e.g. --subpen eng)")
	shareC.Flags().BoolVar(&o.allowFragmentedUDP, "allow-fragmented-udp", false, "raise UDP port-share payload ceiling from 1228B to 1472B (max 2 IPv4 fragments; off by default)")
	shareC.Flags().BoolVar(&o.confirmPort, "confirm-port", false, "explicitly confirm sharing a sensitive port (e.g. 11434 Ollama, 25575 RCON, local proxy)")
	shareC.Flags().StringVar(&o.stateDir, "state-dir", "", "run in sealed foreground mode using this enrolled server state directory (for containers/systemd)")
	shareC.Flags().StringVar(&o.upstreamHost, "upstream-host", "", "optional Host header to send to a unix:// upstream (default: <name>.<zone>)")
	shareC.Flags().StringVar(&o.upstreamCertSHA256, "upstream-cert-sha256", "", "pin the upstream HTTPS leaf certificate's SPKI SHA-256 fingerprint (64 hex chars; survives cert renewal on the same key)")
	shareC.Flags().StringVar(&o.upstreamCA, "upstream-ca", "", "path to a PEM CA certificate file used only for this share's HTTPS upstream (keeps hostname/IP verification on; never added to system roots)")
	shareC.Flags().StringVar(&o.upstreamServerName, "upstream-servername", "", "TLS ServerName (SNI and hostname verification target) for an HTTPS upstream (useful with --upstream-ca when the LAN cert has no IP SAN)")
	shareC.Flags().BoolVar(&o.identityHeaders, "identity-headers", false, "pass verified X-Hogman-* caller identity headers to a local upstream target (off by default; use sealed unix:// mode for automatic sign-in)")
	shareC.Flags().StringVar(&goneShareCode, "code", "", "")
	_ = shareC.Flags().MarkHidden("code")

	shareListC := &cobra.Command{
		Use:   "list",
		Short: "List what this server shares",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.shareList(cmdContext(cmd), o.pen, o.jsonOut)
		},
	}
	shareListC.Flags().StringVar(&o.pen, "pen", "", "filter shares to one pen (short name or full zone; or set HOGMAN_PEN)")
	shareListC.Flags().BoolVar(&o.jsonOut, "json", false, "output shares as JSON")

	shareStopC := &cobra.Command{
		Use:   "stop <name>",
		Short: "Take a share down and give its name back",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return usageErrorf("usage: %s share stop <name> [--pen ZONE] [--force]", bin)
			}
			return h.shareStop(cmdContext(cmd), args[0], *o)
		},
	}
	shareStopC.Flags().StringVar(&o.pen, "pen", "", "which pen, if the same name is shared on more than one pen")
	shareStopC.Flags().StringVar(&o.subPen, "subpen", "", "sub-pen slug if stopping a sub-pen share by short name")
	shareStopC.Flags().BoolVar(&o.force, "force", false, "remove the share locally from pen.json if the host daemon is stopped")

	shareC.AddCommand(shareListC, shareStopC)
	return shareC
}

func newBridgeCmd(h cliHandlers) *cobra.Command {
	var bo bridge.Options
	cmd := &cobra.Command{
		Use:    "bridge",
		Short:  "Bridge a Unix domain socket to a loopback TCP port (for sealed containers)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.bridge(bo)
		},
	}
	cmd.Flags().StringVar(&bo.ListenUnix, "listen-unix", "", "absolute filesystem path for the listening Unix domain socket")
	cmd.Flags().StringVar(&bo.ForwardTCP, "forward-tcp", "", "loopback TCP target to forward connections to (e.g. 127.0.0.1:8080)")
	cmd.Flags().StringVar(&bo.CheckUnix, "check", "", "healthcheck mode: verify the given Unix socket is accepting connections and exit 0")
	cmd.Flags().IntVar(&bo.MaxConns, "max-conns", 256, "maximum concurrent forwarded connections")
	return cmd
}

func newVersionCmd(h cliHandlers) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version and platform",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Fprintf(h.out, "hogman %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
}

func newCompletionCmd(root *cobra.Command, h cliHandlers) *cobra.Command {
	return &cobra.Command{
		Use:       "completion [bash|zsh|fish|powershell]",
		Short:     "Print a shell completion script to stdout",
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch args[0] {
			case "bash":
				return root.GenBashCompletionV2(h.out, true)
			case "zsh":
				return root.GenZshCompletion(h.out)
			case "fish":
				return root.GenFishCompletion(h.out, true)
			case "powershell":
				return root.GenPowerShellCompletionWithDesc(h.out)
			}
			return usageErrorf("unsupported shell %q", args[0])
		},
	}
}

// Hidden internal service commands: argument shapes MUST stay byte-for-byte
// compatible with already-installed launchd plists, systemd units, and tasks.
func newInternalServiceCmds(h cliHandlers) []*cobra.Command {
	return []*cobra.Command{
		{
			Use:    "agent <dir>",
			Hidden: true,
			Args:   cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return h.agent(args[0])
			},
		},
		{
			Use:    "__agent-logout <dir>",
			Hidden: true,
			Args:   cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				h.agentLogout(args[0])
				return nil
			},
		},
		{
			Use:    "__hostd-run <dir>",
			Hidden: true,
			Args:   cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return h.hostdRun(cmdContext(cmd), args[0])
			},
		},
		{
			Use:    "__start-detached <agent|hostd> <dir>",
			Hidden: true,
			Args:   cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				if args[0] != "agent" && args[0] != "hostd" {
					return usageErrorf("unknown detached target %q", args[0])
				}
				return h.startDetached(args[0], args[1])
			},
		},
	}
}
