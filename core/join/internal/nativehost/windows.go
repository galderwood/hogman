//go:build windows

package nativehost

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

func isolateNativeStdout() (*os.File, error) {
	out := os.Stdout
	os.Stdout = os.Stderr
	return out, nil
}

// windowsNativeRegPrefix is the HKCU subkey root (overridable in tests so unit
// tests never modify the runner's real Chrome/Edge/Firefox registry keys).
var windowsNativeRegPrefix = "Software"

var windowsNativeBrowsers = []struct {
	kind   string
	subkey string
}{
	{kind: "chrome", subkey: `Google\Chrome\NativeMessagingHosts\` + HostName},
	{kind: "chrome", subkey: `BraveSoftware\Brave-Browser\NativeMessagingHosts\` + HostName},
	{kind: "chrome", subkey: `Microsoft\Edge\NativeMessagingHosts\` + HostName},
	{kind: "chrome", subkey: `Chromium\NativeMessagingHosts\` + HostName},
	{kind: "firefox", subkey: `Mozilla\NativeMessagingHosts\` + HostName},
}

func InstallBinary(canonicalBin, hostPath string) error {
	if fsutil.SameFilePath(canonicalBin, hostPath) {
		return nil
	}
	return fsutil.CopyExecutableAtomic(canonicalBin, hostPath)
}

func registerNativeManifests(configBase, hostPath string, chromeIDs, firefoxIDs []string, _ func(string, ...any)) (int, error) {
	return registerNativeManifestsUnder(windowsNativeRegPrefix, configBase, hostPath, chromeIDs, firefoxIDs)
}

func registerNativeManifestsUnder(regPrefix, configBase, hostPath string, chromeIDs, firefoxIDs []string) (int, error) {
	binDir := filepath.Join(configBase, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return 0, err
	}
	chromePath := filepath.Join(binDir, HostName+".chrome.json")
	firefoxPath := filepath.Join(binDir, HostName+".firefox.json")

	hasChrome := false
	if len(chromeIDs) > 0 {
		b, err := RenderChromeManifest(hostPath, chromeIDs)
		if err != nil {
			return 0, err
		}
		if err := fsutil.WriteFileAtomic(chromePath, b, 0o644); err != nil {
			return 0, err
		}
		hasChrome = true
	}
	hasFirefox := false
	if len(firefoxIDs) > 0 {
		b, err := RenderFirefoxManifest(hostPath, firefoxIDs)
		if err != nil {
			return 0, err
		}
		if err := fsutil.WriteFileAtomic(firefoxPath, b, 0o644); err != nil {
			return 0, err
		}
		hasFirefox = true
	}

	written := 0
	for _, b := range windowsNativeBrowsers {
		var manifestPath string
		switch b.kind {
		case "chrome":
			if !hasChrome {
				continue
			}
			manifestPath = chromePath
		case "firefox":
			if !hasFirefox {
				continue
			}
			manifestPath = firefoxPath
		}
		keyPath := regPrefix + `\` + b.subkey
		k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
		if err != nil {
			return written, fmt.Errorf("register HKCU\\%s: %w", keyPath, err)
		}
		err = k.SetStringValue("", manifestPath)
		_ = k.Close()
		if err != nil {
			return written, fmt.Errorf("register HKCU\\%s: %w", keyPath, err)
		}
		written++
	}
	return written, nil
}

func unregisterNativeManifests(configBase string) {
	unregisterNativeManifestsUnder(windowsNativeRegPrefix, configBase)
}

func unregisterNativeManifestsUnder(regPrefix, configBase string) {
	for _, b := range windowsNativeBrowsers {
		keyPath := regPrefix + `\` + b.subkey
		if err := registry.DeleteKey(registry.CURRENT_USER, keyPath); err != nil && !errors.Is(err, registry.ErrNotExist) {
			continue
		}
	}
	binDir := filepath.Join(configBase, "bin")
	_ = os.Remove(filepath.Join(binDir, HostName+".chrome.json"))
	_ = os.Remove(filepath.Join(binDir, HostName+".firefox.json"))
}

func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

func currentProcessOwnerSID() *windows.SID {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return nil
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil {
		return nil
	}
	return tu.User.Sid
}

func sameProcessOwnerSID(h windows.Handle, want *windows.SID) bool {
	if want == nil {
		return false
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false
	}
	return want.Equals(tu.User.Sid)
}

// stopRunningNativeHosts terminates any running native messaging host process
// whose executable image resolves to hostPath (or hostPath.old after an atomic
// Windows binary swap) and matches the current user's SID, so upgrades
// immediately recycle stale hosts and `hogman uninstall` releases the file lock.
func stopRunningNativeHosts(hostPath string) int {
	if hostPath == "" {
		return 0
	}
	oldPath := hostPath + ".old"
	_, errCur := os.Stat(hostPath)
	_, errOld := os.Stat(oldPath)
	if errCur != nil && errOld != nil {
		return 0
	}
	wantSID := currentProcessOwnerSID()
	if wantSID == nil {
		return 0
	}
	wantBase := filepath.Base(hostPath)
	wantOldBase := filepath.Base(oldPath)
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	selfPID := uint32(os.Getpid())
	stopped := 0
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err := windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if entry.ProcessID == 0 || entry.ProcessID == selfPID {
			continue
		}
		exeName := windows.UTF16ToString(entry.ExeFile[:])
		if !strings.EqualFold(exeName, wantBase) && !strings.EqualFold(exeName, wantOldBase) {
			continue
		}
		if stopVerifiedExeHandle(entry.ProcessID, hostPath, oldPath, wantSID) {
			stopped++
		}
	}
	if stopped > 0 {
		_ = os.Remove(oldPath)
	}
	return stopped
}

func stopVerifiedExeHandle(pid uint32, hostPath, oldPath string, wantSID *windows.SID) bool {
	access := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE | windows.SYNCHRONIZE)
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	if event, err := windows.WaitForSingleObject(h, 0); err != nil || event != uint32(windows.WAIT_TIMEOUT) {
		return false
	}
	if !sameProcessOwnerSID(h, wantSID) {
		return false
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return false
	}
	gotExe := windows.UTF16ToString(buf[:size])
	if !fsutil.SameFilePath(gotExe, hostPath) && !fsutil.SameFilePath(gotExe, oldPath) {
		return false
	}
	if err := windows.TerminateProcess(h, 0); err != nil {
		return false
	}
	_, _ = windows.WaitForSingleObject(h, 3000)
	return true
}
