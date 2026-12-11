package platform

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func UnitPath(zone string) string {
	base, _ := os.UserConfigDir()
	return filepath.Join(base, "systemd", "user", UnitName(zone))
}

func ShareUnitPath(c *state.ShareConfig) string {
	base, _ := os.UserConfigDir()
	return filepath.Join(base, "systemd", "user", ShareUnitName(c))
}

func HostdUnitPath() string {
	base, _ := os.UserConfigDir()
	return filepath.Join(base, "systemd", "user", HostdUnitName)
}

func ServiceConfigured(zone string) bool {
	_, err := os.Stat(UnitPath(zone))
	return err == nil
}

func ConfiguredAgentBinary(zone string) string {
	b, err := os.ReadFile(UnitPath(zone))
	if err != nil {
		return ""
	}
	return ParseSystemdUnitExecBinary(string(b))
}

func ShareServiceConfigured(c *state.ShareConfig) bool {
	_, err := os.Stat(ShareUnitPath(c))
	return err == nil
}

func HostdServiceConfigured() bool {
	_, err := os.Stat(HostdUnitPath())
	return err == nil
}

// systemctlRun is a test seam for verifying systemd --user unit ownership
// isolation without touching a host's live user session.
var systemctlRun = Run

func systemctlBin() string {
	if p := LinuxSystemTool("systemctl"); p != "" {
		return p
	}
	return "/usr/bin/systemctl"
}

func haveUserSystemd() bool {
	sc := systemctlBin()
	if sc == "" {
		return false
	}
	_, err := systemctlRun(sc, "--user", "show-environment")
	return err == nil
}

// systemdUnitOwnership checks whether unit (loaded in systemd --user or on disk
// at unitPath) belongs to dir. Only returns owned=true when the unit's
// `agent <dir>` / `__share-run <dir>` argument matches dir (or exists at
// unitPath without a conflicting dir), preventing an alternate-XDG_CONFIG_HOME
// invocation from stopping another config base's live systemd user service.
func systemdUnitOwnership(unit, unitPath, dir string) (owned bool, foreignDir string) {
	if haveUserSystemd() {
		sc := systemctlBin()
		var loadedDir string
		if fragOut, err := systemctlRun(sc, "--user", "show", "-p", "FragmentPath", "--value", unit); err == nil {
			if fragPath := strings.TrimSpace(fragOut); fragPath != "" {
				if b, rerr := os.ReadFile(fragPath); rerr == nil {
					loadedDir = ParseSystemdUnitAgentDir(string(b))
				}
			}
		}
		if loadedDir == "" {
			if execOut, err := systemctlRun(sc, "--user", "show", "-p", "ExecStart", "--value", unit); err == nil {
				loadedDir = ParseSystemctlShowAgentDir(execOut)
			}
		}
		if loadedDir != "" {
			if fsutil.SameFilePath(loadedDir, dir) {
				return true, ""
			}
			return false, loadedDir
		}
	}
	if b, err := os.ReadFile(unitPath); err == nil {
		unitDir := ParseSystemdUnitAgentDir(string(b))
		if unitDir != "" && !fsutil.SameFilePath(unitDir, dir) {
			return false, unitDir
		}
		return true, ""
	}
	return false, ""
}

// installSystemdUnit writes content atomically to path, reloads systemd --user,
// and enables + starts unit. If removeOnFail is true, path is removed and
// daemon-reload is re-run when enable fails.
func installSystemdUnit(unit, path, content string, removeOnFail bool) (string, error) {
	if err := fsutil.WriteFileAtomic(path, []byte(content), 0o644); err != nil {
		return "", err
	}
	sc := systemctlBin()
	_, _ = systemctlRun(sc, "--user", "daemon-reload")
	out, err := systemctlRun(sc, "--user", "enable", "--now", unit)
	if err != nil && removeOnFail {
		_ = os.Remove(path)
		_, _ = systemctlRun(sc, "--user", "daemon-reload")
	}
	return out, err
}

// StartAgentService runs the agent as a systemd user service where available,
// otherwise as a plain background process. A --no-service join never stops or
// rewrites user services.
func StartAgentService(bin, dir string, c *state.AgentConfig, noService bool, note func(string, ...any)) error {
	if noService {
		StopDetached(dir)
		return StartDetached(bin, dir)
	}
	if owned, foreignDir := systemdUnitOwnership(UnitName(c.Zone), UnitPath(c.Zone), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s user service alone (belongs to %s); running in the background until restart", c.Zone, foreignDir)
		StopDetached(dir)
		return StartDetached(bin, dir)
	}
	existed := ServiceConfigured(c.Zone)
	StopAgent(dir, c)
	if !haveUserSystemd() {
		emitNote(note, "no user service manager here; running in the background until restart")
		return StartDetached(bin, dir)
	}
	unit := RenderSystemdUnit(c.Zone, bin, dir)
	if out, err := installSystemdUnit(UnitName(c.Zone), UnitPath(c.Zone), unit, !existed); err != nil {
		if out == "" {
			return err
		}
		return clierr.Errorf("could not start the background service: %v\n%s", err, out)
	}
	emitNote(note, "it will start by itself when you log in")
	return nil
}

func StartExistingBinary(bin, dir string, c *state.AgentConfig, noService bool, note func(string, ...any)) error {
	if noService || !haveUserSystemd() {
		return StartDetached(bin, dir)
	}
	if owned, foreignDir := systemdUnitOwnership(UnitName(c.Zone), UnitPath(c.Zone), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s user service alone (belongs to %s); running in the background until restart", c.Zone, foreignDir)
		return StartDetached(bin, dir)
	}
	unit := RenderSystemdUnit(c.Zone, bin, dir)
	if out, err := installSystemdUnit(UnitName(c.Zone), UnitPath(c.Zone), unit, false); err != nil {
		if out != "" {
			emitNote(note, "could not start user service for %s (%s); running in the background until restart", c.Zone, link.SingleLine(out))
		} else {
			emitNote(note, "could not write user service for %s (%v); running in the background until restart", c.Zone, err)
		}
		return StartDetached(bin, dir)
	}
	return nil
}

func RewriteAgentService(bin, dir string, c *state.AgentConfig) error {
	unit := RenderSystemdUnit(c.Zone, bin, dir)
	if err := fsutil.WriteFileAtomic(UnitPath(c.Zone), []byte(unit), 0o644); err != nil {
		return err
	}
	if haveUserSystemd() {
		_, _ = systemctlRun(systemctlBin(), "--user", "daemon-reload")
	}
	return nil
}

func RewriteShareService(bin, dir string, c *state.ShareConfig) error {
	unit := RenderShareSystemdUnit(c, bin, dir)
	if err := fsutil.WriteFileAtomic(ShareUnitPath(c), []byte(unit), 0o644); err != nil {
		return err
	}
	if haveUserSystemd() {
		_, _ = systemctlRun(systemctlBin(), "--user", "daemon-reload")
	}
	return nil
}

func StopAgent(dir string, c *state.AgentConfig) {
	unit := UnitName(c.Zone)
	unitPath := UnitPath(c.Zone)
	if owned, foreignDir := systemdUnitOwnership(unit, unitPath, dir); owned {
		if haveUserSystemd() {
			sc := systemctlBin()
			_, _ = systemctlRun(sc, "--user", "disable", "--now", unit)
			_ = os.Remove(unitPath)
			_, _ = systemctlRun(sc, "--user", "daemon-reload")
		} else {
			_ = os.Remove(unitPath)
		}
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s user service alone (belongs to %s)\n", c.Zone, foreignDir)
	}
	StopDetached(dir)
}

// StopAgentPreserveService stops the running pen agent WITHOUT removing or
// disabling its systemd user unit file (used during updates). Only stops the
// systemd user service if it belongs to dir.
func StopAgentPreserveService(dir string, c *state.AgentConfig) {
	unit := UnitName(c.Zone)
	unitPath := UnitPath(c.Zone)
	if owned, foreignDir := systemdUnitOwnership(unit, unitPath, dir); owned {
		if haveUserSystemd() {
			_, _ = systemctlRun(systemctlBin(), "--user", "stop", unit)
		}
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s user service alone (belongs to %s)\n", c.Zone, foreignDir)
	}
	StopDetached(dir)
}

func orphanAgentPIDsForDir(dir string) []int {
	cleanDir := filepath.Clean(dir)
	if cleanDir == "" || cleanDir == "." || cleanDir == "/" {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	myPID := os.Getpid()
	myUID := uint32(os.Getuid())
	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == myPID {
			continue
		}
		fi, err := os.Stat(filepath.Join("/proc", e.Name()))
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != myUID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
		if len(parts) < 3 {
			continue
		}
		exeBase := filepath.Base(string(parts[0]))
		if !strings.HasPrefix(exeBase, "hogman") {
			continue
		}
		matched := false
		for i := 1; i+1 < len(parts); i++ {
			if string(parts[i]) == "agent" && filepath.Clean(string(parts[i+1])) == cleanDir {
				matched = true
				break
			}
		}
		if !matched {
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

func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

func linuxLingerEnabled() bool {
	name := currentUsername()
	if name == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join("/var/lib/systemd/linger", name)); err == nil {
		return true
	}
	lc := LinuxSystemTool("loginctl")
	if lc == "" {
		return false
	}
	out, err := Run(lc, "show-user", name, "-p", "Linger", "--value")
	return err == nil && strings.EqualFold(strings.TrimSpace(out), "yes")
}

func StartShareServiceWithBinary(bin, dir string, c *state.ShareConfig, noService bool, note func(string, ...any)) (bool, int, error) {
	logPath := filepath.Join(dir, "share.log")
	if noService || !haveUserSystemd() {
		if !noService {
			emitNote(note, "no user service manager here; running in the background until restart")
		}
		pid, err := SpawnDetached(logPath, bin, "__share-run", dir)
		return false, pid, err
	}
	if owned, foreignDir := systemdUnitOwnership(ShareUnitName(c), ShareUnitPath(c), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s share user service alone (belongs to %s); running in the background until restart", c.FQDN(), foreignDir)
		pid, serr := SpawnDetached(logPath, bin, "__share-run", dir)
		return false, pid, serr
	}
	existed := ShareServiceConfigured(c)
	unit := RenderShareSystemdUnit(c, bin, dir)
	if out, err := installSystemdUnit(ShareUnitName(c), ShareUnitPath(c), unit, !existed); err != nil {
		if out == "" {
			return false, 0, err
		}
		return false, 0, clierr.Errorf("could not start the background service: %v\n%s", err, out)
	}
	emitNote(note, "it will start by itself when you log in")
	if !linuxLingerEnabled() {
		if name := currentUsername(); name != "" {
			emitNote(note, "to keep running after you log out (e.g. on a server): sudo loginctl enable-linger %s", name)
		} else {
			emitNote(note, "to keep running after you log out (e.g. on a server): sudo loginctl enable-linger $USER")
		}
	}
	return true, 0, nil
}

func StopShareService(c *state.ShareConfig) {
	unit := ShareUnitName(c)
	path := ShareUnitPath(c)
	dir := state.ShareDir(c.Zone, c.Name)
	if owned, foreignDir := systemdUnitOwnership(unit, path, dir); owned {
		if haveUserSystemd() {
			sc := systemctlBin()
			_, _ = systemctlRun(sc, "--user", "disable", "--now", unit)
			_ = os.Remove(path)
			_, _ = systemctlRun(sc, "--user", "daemon-reload")
			return
		}
		_ = os.Remove(path)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s share user service alone (belongs to %s)\n", c.FQDN(), foreignDir)
	}
}

// StartHostdServiceWithBinary starts the multiplexed host daemon as a systemd
// user service where available (unless noService is true), falling back to a
// detached background process logging to <hostsBase>/hostd.log.
// Note: RenderHostdSystemdUnit in service_templates.go renders the hardened
// system-level systemd unit for dedicated non-root server deployments.
func StartHostdServiceWithBinary(bin, hostsBase string, noService bool, note func(string, ...any)) (bool, int, error) {
	if err := os.MkdirAll(hostsBase, 0o700); err != nil {
		return false, 0, err
	}
	logPath := filepath.Join(hostsBase, "hostd.log")
	if noService || !haveUserSystemd() {
		if !noService {
			emitNote(note, "no user service manager here; running host daemon in the background until restart")
		}
		pid, err := SpawnDetached(logPath, bin, "__hostd-run", hostsBase)
		return false, pid, err
	}
	if owned, foreignDir := systemdUnitOwnership(HostdUnitName, HostdUnitPath(), hostsBase); !owned && foreignDir != "" {
		emitNote(note, "leaving existing host daemon user service alone (belongs to %s); running in the background until restart", foreignDir)
		pid, serr := SpawnDetached(logPath, bin, "__hostd-run", hostsBase)
		return false, pid, serr
	}
	existed := HostdServiceConfigured()
	unit := RenderHostdUserSystemdUnit(bin, hostsBase)
	if out, err := installSystemdUnit(HostdUnitName, HostdUnitPath(), unit, !existed); err != nil {
		if out == "" {
			return false, 0, err
		}
		return false, 0, clierr.Errorf("could not start the background host daemon service: %v\n%s", err, out)
	}
	emitNote(note, "host daemon will start by itself when you log in")
	if !linuxLingerEnabled() {
		if name := currentUsername(); name != "" {
			emitNote(note, "to keep running after you log out (e.g. on a server): sudo loginctl enable-linger %s", name)
		} else {
			emitNote(note, "to keep running after you log out (e.g. on a server): sudo loginctl enable-linger $USER")
		}
	}
	return true, 0, nil
}

// StopHostdService stops a running host daemon managed by systemd --user or a
// detached hostd.pid process for hostsBase.
func StopHostdService(hostsBase string) {
	unitPath := HostdUnitPath()
	if owned, foreignDir := systemdUnitOwnership(HostdUnitName, unitPath, hostsBase); owned {
		if haveUserSystemd() {
			sc := systemctlBin()
			_, _ = systemctlRun(sc, "--user", "stop", HostdUnitName)
		}
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing host daemon user service alone (belongs to %s)\n", foreignDir)
	}
	StopPIDFile(filepath.Join(hostsBase, "hostd.pid"), 4*time.Second)
}

// RemoveHostdService stops the host daemon and disables/removes its systemd
// user unit file when owned by hostsBase (used when the last pen is disconnected).
func RemoveHostdService(hostsBase string) {
	unitPath := HostdUnitPath()
	if owned, foreignDir := systemdUnitOwnership(HostdUnitName, unitPath, hostsBase); owned {
		if haveUserSystemd() {
			sc := systemctlBin()
			_, _ = systemctlRun(sc, "--user", "disable", "--now", HostdUnitName)
			_ = os.Remove(unitPath)
			_, _ = systemctlRun(sc, "--user", "daemon-reload")
		} else {
			_ = os.Remove(unitPath)
		}
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing host daemon user service alone (belongs to %s)\n", foreignDir)
	}
	StopPIDFile(filepath.Join(hostsBase, "hostd.pid"), 4*time.Second)
}

func SetSystemProxy(c *state.AgentConfig, pens []*state.AgentConfig, _ func(string, ...any)) (string, bool, error) {
	pens = state.NormalizePenConfigs(pens, c)
	stableURL := c.PACURL()
	if host := agent.PickPACHost(pens); host != nil {
		stableURL = host.PACURL()
	}
	return FormatBrowserProxyInstructions("linux", stableURL, c.Zone, state.PenZoneNames(pens), nil), false, nil
}

func ClearSystemProxy(leaving *state.AgentConfig, remaining []*state.AgentConfig) string {
	remaining = state.NormalizePenConfigs(remaining, nil)
	host := agent.PickPACHost(remaining)
	if host == nil {
		return ""
	}
	if leaving == nil {
		return "make sure your browser's automatic proxy configuration points to " + host.PACURL() +
			" for your remaining pen(s): " + strings.Join(state.PenZoneNames(remaining), ", ")
	}
	return "if your browser's automatic proxy configuration was pointing at " + leaving.PACURL() +
		", update it to " + host.PACURL() + " for your remaining pen(s): " + strings.Join(state.PenZoneNames(remaining), ", ")
}
