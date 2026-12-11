package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/link"
)

const (
	// HostConfigFilename is the top-level multi-pen daemon state file inside HostsBase.
	HostConfigFilename = "hostd.json"
	// HostPenConfigFilename is each connected pen's config file inside <HostsBase>/<zone>.
	HostPenConfigFilename = "pen.json"
)

// HostsBaseIn returns the multi-pen host daemon root directory under the given
// parent configuration root (e.g., os.UserConfigDir() or a test temp dir).
func HostsBaseIn(configBase string) string {
	return filepath.Join(configBase, "hogman-hosts")
}

// HostsBase is kept apart from pen connections (StateDir) and legacy shares
// (SharesBase) as a sibling directory (<userConfigDir>/hogman-hosts).
func HostsBase() string {
	return HostsBaseIn(filepath.Dir(filepath.Dir(StateDir("x"))))
}

// HostPenDir validates zone via link.ValidatePenQuery and returns the per-pen
// host daemon state directory (<base>/<cleanZone>). Fails closed on empty base,
// traversal segments, or invalid zone syntax.
func HostPenDir(base, zone string) (string, error) {
	if strings.TrimSpace(base) == "" {
		return "", errors.New("state: hosts base directory is required")
	}
	cleanZone, err := link.ValidatePenQuery(zone)
	if err != nil {
		return "", err
	}
	if cleanZone == "." || cleanZone == ".." || strings.ContainsAny(cleanZone, `/\`) {
		return "", fmt.Errorf("state: invalid host pen zone %q", zone)
	}
	return filepath.Join(filepath.Clean(base), cleanZone), nil
}

// HostPenACMEDir returns the strictly isolated per-pen ACME storage directory
// (<base>/<cleanZone>/acme). ACME account keys and certificates for one pen are
// never shared with any other pen.
func HostPenACMEDir(base, zone string) (string, error) {
	penDir, err := HostPenDir(base, zone)
	if err != nil {
		return "", err
	}
	return filepath.Join(penDir, "acme"), nil
}

// AllHostPensIn lists sorted pen directories under base that contain a pen.json
// entry, skipping dot-prefixed temporary/staging directories and non-directory
// or symlinked entries.
func AllHostPensIn(base string) []string {
	if strings.TrimSpace(base) == "" {
		return nil
	}
	cleanBase := filepath.Clean(base)
	lfi, err := os.Lstat(cleanBase)
	if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(cleanBase)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		if ent.Type()&os.ModeSymlink != 0 || !ent.IsDir() {
			continue
		}
		cleanZone, err := link.ValidatePenQuery(name)
		if err != nil || cleanZone != name {
			continue
		}
		dir := filepath.Join(cleanBase, name)
		fi, err := os.Lstat(filepath.Join(dir, HostPenConfigFilename))
		if err != nil || fi.IsDir() {
			continue
		}
		out = append(out, dir)
	}
	sort.Strings(out)
	return out
}

// AllHostPens lists sorted pen directories under HostsBase().
func AllHostPens() []string {
	return AllHostPensIn(HostsBase())
}
