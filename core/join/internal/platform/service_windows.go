//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// windowsRunRegPath is the per-user autostart registry key under HKCU
// (overridable in tests so unit tests never touch the host's real Run key).
var windowsRunRegPath = `Software\Microsoft\Windows\CurrentVersion\Run`

func hasWindowsRunValue(name string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, windowsRunRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(name)
	return err == nil && strings.TrimSpace(val) != ""
}

func setWindowsRunValue(name, cmd string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, windowsRunRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, cmd)
}

func deleteWindowsRunValue(name string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, windowsRunRegPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return
	}
}

func getWindowsRunValue(name string) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, windowsRunRegPath, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

func ServiceConfigured(zone string) bool {
	return hasWindowsRunValue(WindowsRunValueName(zone))
}

func ConfiguredAgentBinary(zone string) string {
	return ParseWindowsRunBinary(getWindowsRunValue(WindowsRunValueName(zone)))
}

func ShareServiceConfigured(c *state.ShareConfig) bool {
	return hasWindowsRunValue(WindowsShareRunValueName(c))
}

func HostdServiceConfigured() bool {
	return hasWindowsRunValue(HostdWindowsRunValueName)
}

func RewriteAgentService(bin, dir string, c *state.AgentConfig) error {
	cmd, err := RenderWindowsRunCommand(bin, "agent", dir)
	if err != nil {
		return err
	}
	return setWindowsRunValue(WindowsRunValueName(c.Zone), cmd)
}

func RewriteShareService(bin, dir string, c *state.ShareConfig) error {
	cmd, err := RenderWindowsRunCommand(bin, "share", dir)
	if err != nil {
		return err
	}
	return setWindowsRunValue(WindowsShareRunValueName(c), cmd)
}

// windowsRunOwnership checks whether the HKCU Run value valName belongs to dir.
// Prevents an alternate config base from deleting or clobbering another config
// base's live Windows autostart entry for the same pen or share.
func windowsRunOwnership(valName, dir string) (owned bool, foreignDir string) {
	raw := getWindowsRunValue(valName)
	if raw == "" {
		return false, ""
	}
	loadedDir := ParseWindowsRunAgentDir(raw)
	if loadedDir != "" {
		if fsutil.SameFilePath(loadedDir, dir) || strings.EqualFold(filepath.Clean(loadedDir), filepath.Clean(dir)) {
			return true, ""
		}
		return false, loadedDir
	}
	return true, ""
}

// StartAgentService registers an unprivileged HKCU Run entry (unless noService
// is true) and launches the agent detached with no console window. A
// --no-service join never stops or rewrites login autostart entries.
func StartAgentService(bin, dir string, c *state.AgentConfig, noService bool, note func(string, ...any)) error {
	if noService {
		StopDetached(dir)
		return StartDetached(bin, dir)
	}
	if owned, foreignDir := windowsRunOwnership(WindowsRunValueName(c.Zone), dir); !owned && foreignDir != "" {
		emitNote(note, "leaving existing %s login autostart alone (belongs to %s); running in the background until restart", c.Zone, foreignDir)
		StopDetached(dir)
		return StartDetached(bin, dir)
	}
	StopAgent(dir, c)
	if err := RewriteAgentService(bin, dir, c); err != nil {
		emitNote(note, "could not register Windows login autostart (%v); running in the background until restart", err)
	} else {
		emitNote(note, "it will start by itself when you log in")
	}
	return StartDetached(bin, dir)
}

// StartExistingBinary starts an already-installed binary and refreshes its
// Windows login autostart entry unless noService is true (used during updates).
func StartExistingBinary(bin, dir string, c *state.AgentConfig, noService bool, note func(string, ...any)) error {
	if !noService {
		if owned, foreignDir := windowsRunOwnership(WindowsRunValueName(c.Zone), dir); !owned && foreignDir != "" {
			emitNote(note, "leaving existing %s login autostart alone (belongs to %s); running in the background until restart", c.Zone, foreignDir)
			return StartDetached(bin, dir)
		}
		if err := RewriteAgentService(bin, dir, c); err != nil {
			emitNote(note, "could not update Windows login autostart for %s (%v); running in the background until restart", c.Zone, err)
		}
	}
	return StartDetached(bin, dir)
}

func StopAgent(dir string, c *state.AgentConfig) {
	valName := WindowsRunValueName(c.Zone)
	if owned, foreignDir := windowsRunOwnership(valName, dir); owned {
		deleteWindowsRunValue(valName)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s login autostart alone (belongs to %s)\n", c.Zone, foreignDir)
	}
	StopDetached(dir)
}

// StopAgentPreserveService stops the running pen agent WITHOUT removing its
// HKCU Run login autostart entry (used during updates).
func StopAgentPreserveService(dir string, _ *state.AgentConfig) {
	StopDetached(dir)
}

// HasLiveAgentForDir reports whether a live hogman or legacy hogman-join agent
// process is currently recorded in dir/agent.pid.
func HasLiveAgentForDir(dir string) bool {
	pid, _ := ReadLiveHogmanPID(filepath.Join(dir, "agent.pid"))
	return pid > 0
}

func StopOrphanAgentForDir(string) {}

func StartShareServiceWithBinary(bin, dir string, c *state.ShareConfig, noService bool, note func(string, ...any)) (bool, int, error) {
	managed := false
	valName := WindowsShareRunValueName(c)
	existed := hasWindowsRunValue(valName)
	if !noService {
		if owned, foreignDir := windowsRunOwnership(valName, dir); !owned && foreignDir != "" {
			emitNote(note, "leaving existing %s share login autostart alone (belongs to %s); running in the background until restart", c.FQDN(), foreignDir)
		} else if err := RewriteShareService(bin, dir, c); err != nil {
			emitNote(note, "could not register Windows login autostart (%v); running in the background until restart", err)
		} else {
			managed = true
			emitNote(note, "it will start by itself when you log in")
		}
	}
	pid, err := SpawnDetached(filepath.Join(dir, "share.log"), bin, "__share-run", dir)
	if err != nil {
		if managed && !existed {
			deleteWindowsRunValue(valName)
		}
		return false, 0, err
	}
	return managed, pid, nil
}

func StopShareService(c *state.ShareConfig) {
	valName := WindowsShareRunValueName(c)
	dir := state.ShareDir(c.Zone, c.Name)
	if owned, foreignDir := windowsRunOwnership(valName, dir); owned {
		deleteWindowsRunValue(valName)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing %s share login autostart alone (belongs to %s)\n", c.FQDN(), foreignDir)
	}
}

func StartHostdServiceWithBinary(bin, hostsBase string, noService bool, note func(string, ...any)) (bool, int, error) {
	if err := os.MkdirAll(hostsBase, 0o700); err != nil {
		return false, 0, err
	}
	managed := false
	existed := HostdServiceConfigured()
	if !noService {
		if owned, foreignDir := windowsRunOwnership(HostdWindowsRunValueName, hostsBase); !owned && foreignDir != "" {
			emitNote(note, "leaving existing host daemon login autostart alone (belongs to %s); running in the background until restart", foreignDir)
		} else if cmd, err := RenderWindowsRunCommand(bin, "hostd", hostsBase); err != nil {
			emitNote(note, "could not render Windows host daemon autostart (%v); running in the background until restart", err)
		} else if err := setWindowsRunValue(HostdWindowsRunValueName, cmd); err != nil {
			emitNote(note, "could not register Windows host daemon login autostart (%v); running in the background until restart", err)
		} else {
			managed = true
			emitNote(note, "host daemon will start by itself when you log in")
		}
	}
	pid, err := SpawnDetached(filepath.Join(hostsBase, "hostd.log"), bin, "__hostd-run", hostsBase)
	if err != nil {
		if managed && !existed {
			deleteWindowsRunValue(HostdWindowsRunValueName)
		}
		return false, 0, err
	}
	return managed, pid, nil
}

func StopHostdService(hostsBase string) {
	StopPIDFile(filepath.Join(hostsBase, "hostd.pid"), 4*time.Second)
}

// RemoveHostdService stops the host daemon and removes its HKCU Run login
// autostart entry when owned by hostsBase.
func RemoveHostdService(hostsBase string) {
	if owned, foreignDir := windowsRunOwnership(HostdWindowsRunValueName, hostsBase); owned {
		deleteWindowsRunValue(HostdWindowsRunValueName)
	} else if foreignDir != "" {
		_, _ = fmt.Fprintf(os.Stderr, "  leaving existing host daemon login autostart alone (belongs to %s)\n", foreignDir)
	}
	StopPIDFile(filepath.Join(hostsBase, "hostd.pid"), 4*time.Second)
}

func SetSystemProxy(c *state.AgentConfig, pens []*state.AgentConfig, _ func(string, ...any)) (string, bool, error) {
	pens = state.NormalizePenConfigs(pens, c)
	stableURL := c.PACURL()
	if host := agent.PickPACHost(pens); host != nil {
		stableURL = host.PACURL()
	}
	return FormatBrowserProxyInstructions("windows", stableURL, c.Zone, state.PenZoneNames(pens), nil), false, nil
}

func ClearSystemProxy(leaving *state.AgentConfig, remaining []*state.AgentConfig) string {
	remaining = state.NormalizePenConfigs(remaining, nil)
	host := agent.PickPACHost(remaining)
	if host == nil {
		return ""
	}
	if leaving == nil {
		return "make sure Windows proxy \"Use setup script\" points to " + host.PACURL() +
			" for your remaining pen(s): " + strings.Join(state.PenZoneNames(remaining), ", ")
	}
	return "if Windows proxy \"Use setup script\" was pointing at " + leaving.PACURL() +
		", update it to " + host.PACURL() + " for your remaining pen(s): " + strings.Join(state.PenZoneNames(remaining), ", ")
}
