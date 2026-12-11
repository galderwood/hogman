package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func LaunchPlistPath(zone string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", LaunchLabel(zone)+".plist")
}

func SharePlistPath(c *state.ShareConfig) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", ShareLaunchLabel(c)+".plist")
}

func HostdPlistPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", HostdLaunchLabel+".plist")
}

func ServiceConfigured(zone string) bool {
	_, err := os.Stat(LaunchPlistPath(zone))
	return err == nil
}

func ShareServiceConfigured(c *state.ShareConfig) bool {
	_, err := os.Stat(SharePlistPath(c))
	return err == nil
}

func HostdServiceConfigured() bool {
	_, err := os.Stat(HostdPlistPath())
	return err == nil
}

// launchctlRun and launchctlSleep are hooks overridden in tests to exercise
// bootout polling and bootstrap error-5 retry behavior deterministically.
var (
	launchctlRun   = Run
	launchctlSleep = time.Sleep
)

const (
	bootoutPollInterval = 100 * time.Millisecond
	bootoutPollAttempts = 30 // up to 3s for launchd async teardown
	bootstrapMaxTries   = 5
)

func ConfiguredAgentBinary(zone string) string {
	b, err := os.ReadFile(LaunchPlistPath(zone))
	if err != nil {
		return ""
	}
	return ParseLaunchPlistProgram(string(b))
}

// bootoutLaunchAgent unloads domain/label and waits (bounded) for launchd to
// finish removing the job before a subsequent bootstrap runs, avoiding the
// macOS async bootout -> immediate bootstrap error 5 race.
func bootoutLaunchAgent(domain, label string) {
	target := domain + "/" + label
	_, _ = launchctlRun("/bin/launchctl", "bootout", target)
	for i := 0; i < bootoutPollAttempts; i++ {
		if _, err := launchctlRun("/bin/launchctl", "print", target); err != nil {
			return
		}
		launchctlSleep(bootoutPollInterval)
	}
}

// installLaunchAgent writes plist atomically and loads it into the current
// user's launchd GUI domain. Only removes the plist on failure when removeOnFail
// is true (fresh joins); updates keep the plist on disk so transient launchd
// errors or SSH sessions never delete an installed login item.
func installLaunchAgent(label, path, plist string, removeOnFail bool) (string, error) {
	if err := fsutil.WriteFileAtomic(path, []byte(plist), 0o644); err != nil {
		return "", err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	bootoutLaunchAgent(domain, label)
	var out string
	var err error
	for attempt := 0; attempt < bootstrapMaxTries; attempt++ {
		out, err = launchctlRun("/bin/launchctl", "bootstrap", domain, path)
		if err == nil {
			return out, nil
		}
		if attempt+1 < bootstrapMaxTries {
			launchctlSleep(time.Duration(attempt+1) * 200 * time.Millisecond)
		}
	}
	if removeOnFail {
		_ = os.Remove(path)
	}
	return out, err
}

// launchAgentOwnership checks whether the LaunchAgent label in domain (or on
// disk at plistPath) belongs to dir. It returns:
//   - owned=true when the loaded job or plist belongs to dir (safe to stop/replace)
//   - owned=false, foreignDir!="" when a loaded job or plist belongs to a
//     DIFFERENT config directory (must leave it alone!)
//   - owned=false, foreignDir=="" when no loaded job or plist exists
func launchAgentOwnership(domain, label, plistPath, dir string) (owned bool, foreignDir string) {
	if out, err := launchctlRun("/bin/launchctl", "print", domain+"/"+label); err == nil {
		loadedDir := ParseLaunchctlPrintAgentDir(out)
		if loadedDir == "" {
			if loadedPath := ParseLaunchctlPrintPath(out); loadedPath != "" {
				if b, rerr := os.ReadFile(loadedPath); rerr == nil {
					loadedDir = ParseLaunchPlistAgentDir(string(b))
				}
			}
		}
		if loadedDir != "" {
			if fsutil.SameFilePath(loadedDir, dir) {
				return true, ""
			}
			return false, loadedDir
		}
		// Loaded job without a parseable dir argument: only claim ownership if
		// its plist lives under the current $HOME.
		if _, serr := os.Stat(plistPath); serr == nil {
			return true, ""
		}
		return false, ""
	}
	if b, err := os.ReadFile(plistPath); err == nil {
		plistDir := ParseLaunchPlistAgentDir(string(b))
		if plistDir != "" && !fsutil.SameFilePath(plistDir, dir) {
			return false, plistDir
		}
		return true, ""
	}
	return false, ""
}

// StartAgentService runs the agent as a per-user LaunchAgent (or detached when
// noService is true or launchd has no desktop session). A --no-service join
// never stops or rewrites login services.
func StartAgentService(bin, dir string, c *state.AgentConfig, noService bool, note func(string, ...any)) error {
	if noService {
		StopDetached(dir)
		return StartDetached(bin, dir)
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	if owned, foreignDir := launchAgentOwnership(domain, LaunchLabel(c.Zone), LaunchPlistPath(c.Zone), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s login item alone (belongs to %s); running in the background until restart", c.Zone, foreignDir)
		StopDetached(dir)
		return StartDetached(bin, dir)
	}
	StopAgent(dir, c)
	plist, err := RenderLaunchPlist(LaunchLabel(c.Zone), bin, dir, filepath.Join(dir, "agent.log"))
	if err != nil {
		return err
	}
	if out, err := installLaunchAgent(LaunchLabel(c.Zone), LaunchPlistPath(c.Zone), plist, true); err != nil {
		if out == "" {
			return err
		}
		// No desktop session (for example over SSH): fall back to a plain background process.
		emitNote(note, "could not register a login item (%s); running in the background until restart", link.SingleLine(out))
		return StartDetached(bin, dir)
	}
	emitNote(note, "it will start by itself when you log in")
	return nil
}

// StartExistingBinary starts an already-installed binary as a login item (used during updates).
func StartExistingBinary(bin, dir string, c *state.AgentConfig, noService bool, note func(string, ...any)) error {
	if noService {
		return StartDetached(bin, dir)
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	if owned, foreignDir := launchAgentOwnership(domain, LaunchLabel(c.Zone), LaunchPlistPath(c.Zone), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s login item alone (belongs to %s); running in the background until restart", c.Zone, foreignDir)
		return StartDetached(bin, dir)
	}
	plist, err := RenderLaunchPlist(LaunchLabel(c.Zone), bin, dir, filepath.Join(dir, "agent.log"))
	if err != nil {
		emitNote(note, "could not render login item for %s (%v); running in the background until restart", c.Zone, err)
		return StartDetached(bin, dir)
	}
	if out, err := installLaunchAgent(LaunchLabel(c.Zone), LaunchPlistPath(c.Zone), plist, false); err != nil {
		if out != "" {
			emitNote(note, "could not register login item for %s (%s); running in the background until restart", c.Zone, link.SingleLine(out))
		} else {
			emitNote(note, "could not write login item for %s (%v); running in the background until restart", c.Zone, err)
		}
		return StartDetached(bin, dir)
	}
	return nil
}

func RewriteAgentService(bin, dir string, c *state.AgentConfig) error {
	plist, err := RenderLaunchPlist(LaunchLabel(c.Zone), bin, dir, filepath.Join(dir, "agent.log"))
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(LaunchPlistPath(c.Zone), []byte(plist), 0o644)
}

func RewriteShareService(bin, dir string, c *state.ShareConfig) error {
	plist, err := RenderShareLaunchPlist(c, bin, dir)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(SharePlistPath(c), []byte(plist), 0o644)
}

// StopAgent unloads the pen's LaunchAgent, removes its plist, and stops any
// running agent process. Only touches the LaunchAgent if it belongs to dir so
// an alternate-HOME invocation never disrupts another config base's live agent.
func StopAgent(dir string, c *state.AgentConfig) {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	label := LaunchLabel(c.Zone)
	plistPath := LaunchPlistPath(c.Zone)
	if owned, foreignDir := launchAgentOwnership(domain, label, plistPath, dir); owned {
		bootoutLaunchAgent(domain, label)
		_ = os.Remove(plistPath)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s login item alone (belongs to %s)\n", c.Zone, foreignDir)
	}
	StopDetached(dir)
}

// StopAgentPreserveService stops the running pen agent and unloads it from
// launchd WITHOUT removing its LaunchAgent plist (used during updates so a
// failed or interrupted restart never deletes an installed pen's job file).
// Only unloads the LaunchAgent if it belongs to dir.
func StopAgentPreserveService(dir string, c *state.AgentConfig) {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	label := LaunchLabel(c.Zone)
	plistPath := LaunchPlistPath(c.Zone)
	if owned, foreignDir := launchAgentOwnership(domain, label, plistPath, dir); owned {
		bootoutLaunchAgent(domain, label)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s login item alone (belongs to %s)\n", c.Zone, foreignDir)
	}
	StopDetached(dir)
}

func orphanAgentPIDsForDir(dir string) []int {
	cleanDir := filepath.Clean(dir)
	if cleanDir == "" || cleanDir == "." || cleanDir == "/" {
		return nil
	}
	out, err := Run("/bin/ps", "-u", strconv.Itoa(os.Getuid()), "-o", "pid=,args=")
	if err != nil {
		return nil
	}
	myPID := os.Getpid()
	needle := " agent " + cleanDir
	var pids []int
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:sp]))
		if err != nil || pid <= 1 || pid == myPID {
			continue
		}
		args := strings.TrimSpace(line[sp:])
		idx := strings.Index(args, needle)
		if idx <= 0 {
			continue
		}
		tail := args[idx+len(needle):]
		if tail != "" && tail[0] != ' ' && tail[0] != '\t' {
			continue
		}
		exeBase := filepath.Base(strings.TrimSpace(args[:idx]))
		if !strings.HasPrefix(exeBase, "hogman") {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

// HasLiveAgentForDir reports whether any hogman or legacy hogman-join agent
// process owned by our UID is currently running for dir.
func HasLiveAgentForDir(dir string) bool {
	if pid, _ := ReadLiveHogmanPID(filepath.Join(dir, "agent.pid")); pid > 0 {
		return true
	}
	return len(orphanAgentPIDsForDir(dir)) > 0
}

// StopOrphanAgentForDir finds and stops any hogman or legacy hogman-join agent
// process owned by our UID running `agent <dir>` even if agent.pid is missing
// or stale.
func StopOrphanAgentForDir(dir string) {
	for _, pid := range orphanAgentPIDsForDir(dir) {
		StopProcess(pid, 3*time.Second)
	}
}

func StartShareServiceWithBinary(bin, dir string, c *state.ShareConfig, noService bool, note func(string, ...any)) (bool, int, error) {
	logPath := filepath.Join(dir, "share.log")
	if noService {
		pid, err := SpawnDetached(logPath, bin, "__share-run", dir)
		return false, pid, err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	if owned, foreignDir := launchAgentOwnership(domain, ShareLaunchLabel(c), SharePlistPath(c), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s share login item alone (belongs to %s); running in the background until restart", c.FQDN(), foreignDir)
		pid, serr := SpawnDetached(logPath, bin, "__share-run", dir)
		return false, pid, serr
	}
	existed := ShareServiceConfigured(c)
	plist, err := RenderShareLaunchPlist(c, bin, dir)
	if err != nil {
		return false, 0, err
	}
	if out, err := installLaunchAgent(ShareLaunchLabel(c), SharePlistPath(c), plist, !existed); err != nil {
		if out == "" {
			return false, 0, err
		}
		emitNote(note, "could not register a login item (%s); running in the background until restart", link.SingleLine(out))
		pid, serr := SpawnDetached(logPath, bin, "__share-run", dir)
		return false, pid, serr
	}
	emitNote(note, "it will start by itself when you log in")
	return true, 0, nil
}

func StopShareService(c *state.ShareConfig) {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	label := ShareLaunchLabel(c)
	plistPath := SharePlistPath(c)
	dir := state.ShareDir(c.Zone, c.Name)
	if owned, foreignDir := launchAgentOwnership(domain, label, plistPath, dir); owned {
		bootoutLaunchAgent(domain, label)
		_ = os.Remove(plistPath)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s share login item alone (belongs to %s)\n", c.FQDN(), foreignDir)
	}
}

func StartHostdServiceWithBinary(bin, hostsBase string, noService bool, note func(string, ...any)) (bool, int, error) {
	if err := os.MkdirAll(hostsBase, 0o700); err != nil {
		return false, 0, err
	}
	logPath := filepath.Join(hostsBase, "hostd.log")
	if noService {
		pid, err := SpawnDetached(logPath, bin, "__hostd-run", hostsBase)
		return false, pid, err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	if owned, foreignDir := launchAgentOwnership(domain, HostdLaunchLabel, HostdPlistPath(), hostsBase); !owned && foreignDir != "" {
		emitNote(note, "leaving existing host daemon login item alone (belongs to %s); running in the background until restart", foreignDir)
		pid, serr := SpawnDetached(logPath, bin, "__hostd-run", hostsBase)
		return false, pid, serr
	}
	existed := HostdServiceConfigured()
	plist, err := RenderHostdLaunchPlist(bin, hostsBase)
	if err != nil {
		return false, 0, err
	}
	if out, err := installLaunchAgent(HostdLaunchLabel, HostdPlistPath(), plist, !existed); err != nil {
		if out == "" {
			return false, 0, err
		}
		emitNote(note, "could not register host daemon login item (%s); running in the background until restart", link.SingleLine(out))
		pid, serr := SpawnDetached(logPath, bin, "__hostd-run", hostsBase)
		return false, pid, serr
	}
	emitNote(note, "host daemon will start by itself when you log in")
	return true, 0, nil
}

func StopHostdService(hostsBase string) {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	plistPath := HostdPlistPath()
	if owned, foreignDir := launchAgentOwnership(domain, HostdLaunchLabel, plistPath, hostsBase); owned {
		bootoutLaunchAgent(domain, HostdLaunchLabel)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing host daemon login item alone (belongs to %s)\n", foreignDir)
	}
	StopPIDFile(filepath.Join(hostsBase, "hostd.pid"), 4*time.Second)
}

// RemoveHostdService unloads the host daemon LaunchAgent, removes its plist
// when owned by hostsBase, and stops any detached hostd process.
func RemoveHostdService(hostsBase string) {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	plistPath := HostdPlistPath()
	if owned, foreignDir := launchAgentOwnership(domain, HostdLaunchLabel, plistPath, hostsBase); owned {
		bootoutLaunchAgent(domain, HostdLaunchLabel)
		_ = os.Remove(plistPath)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing host daemon login item alone (belongs to %s)\n", foreignDir)
	}
	StopPIDFile(filepath.Join(hostsBase, "hostd.pid"), 4*time.Second)
}

// networkServices lists the Mac's enabled network services (Wi-Fi, Ethernet...).
func networkServices() []string {
	out, err := Run("/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return nil
	}
	var svcs []string
	for _, l := range strings.Split(out, "\n")[1:] {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "*") {
			svcs = append(svcs, l)
		}
	}
	return svcs
}

// hardwareNetworkServices lists enabled macOS hardware network services (e.g.
// Wi-Fi, USB 10/100/1000 LAN), excluding disabled services, VPN apps, and
// virtual bridges like Thunderbolt Bridge.
func hardwareNetworkServices() []string {
	out, err := Run("/usr/sbin/networksetup", "-listnetworkserviceorder")
	if err != nil {
		return nil
	}
	return HardwareServiceNamesFromOrder(out)
}

func autoProxyState(svc string) (string, bool) {
	out, _ := Run("/usr/sbin/networksetup", "-getautoproxyurl", svc)
	return ParseAutoProxyOutput(out)
}

// SetSystemProxy checks (read-only, no password) whether macOS already points
// at a Hogman automatic proxy URL and returns clear instructions when any
// enabled hardware service still needs configuring.
func SetSystemProxy(c *state.AgentConfig, pens []*state.AgentConfig, note func(string, ...any)) (string, bool, error) {
	known := state.NormalizePenConfigs(pens, c)
	stableURL := c.PACURL()
	if host := agent.PickPACHost(known); host != nil {
		stableURL = host.PACURL()
	}

	var configured, missing, left []string
	configuredURL := ""
	seen := map[string]bool{}
	for _, svc := range hardwareNetworkServices() {
		seen[svc] = true
		cur, enabled := autoProxyState(svc)
		if enabled && cur != "" && state.IsHogmanPACURL(cur, known) {
			configured = append(configured, svc)
			if configuredURL == "" {
				configuredURL = cur
			}
		} else if ShouldLeaveAutoProxy(cur, enabled, known) {
			left = append(left, svc+" ("+cur+")")
		} else {
			missing = append(missing, svc)
		}
	}
	if len(configured) == 0 {
		for _, svc := range networkServices() {
			if seen[svc] {
				continue
			}
			cur, enabled := autoProxyState(svc)
			if enabled && cur != "" && state.IsHogmanPACURL(cur, known) {
				configured = append(configured, svc)
				if configuredURL == "" {
					configuredURL = cur
				}
			}
		}
	}

	if len(left) > 0 {
		emitNote(note, "another automatic proxy is already set on %s (left untouched)", strings.Join(left, ", "))
	}
	if len(configured) > 0 {
		return FormatDarwinProxySummary(configured, missing, configuredURL, stableURL, c.Zone, state.PenZoneNames(known)), true, nil
	}
	return FormatBrowserProxyInstructions("darwin", stableURL, c.Zone, state.PenZoneNames(known), missing), false, nil
}

// ClearSystemProxy checks (read-only, no password) whether macOS still points
// at a leaving or orphaned Hogman automatic proxy URL and returns clear steps
// to update or turn it off in System Settings.
func ClearSystemProxy(leaving *state.AgentConfig, remaining []*state.AgentConfig) string {
	known := state.NormalizePenConfigs(remaining, leaving)
	nextURL := ""
	if host := agent.PickPACHost(remaining); host != nil {
		nextURL = host.PACURL()
	}
	var matching []string
	for _, svc := range networkServices() {
		cur, enabled := autoProxyState(svc)
		if !enabled || cur == "" {
			continue
		}
		if leaving != nil {
			if state.IsHogmanPACURL(cur, []*state.AgentConfig{leaving}) {
				matching = append(matching, svc)
			}
		} else if IsOurPAC(cur, known) {
			if nextURL == "" || !state.IsHogmanPACURL(cur, remaining) {
				matching = append(matching, svc)
			}
		}
	}
	if len(matching) == 0 {
		return ""
	}
	if nextURL != "" {
		return fmt.Sprintf("in System Settings → Network → %s → Details… → Proxies, update \"Automatic proxy configuration\" to %s for your remaining pen(s): %s",
			strings.Join(matching, " / "), nextURL, strings.Join(state.PenZoneNames(remaining), ", "))
	}
	return fmt.Sprintf("turn off \"Automatic proxy configuration\" in System Settings → Network → %s → Details… → Proxies (the local proxy.pac server is now stopped)",
		strings.Join(matching, " / "))
}
