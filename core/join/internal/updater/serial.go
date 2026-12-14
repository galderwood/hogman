package updater

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/releasesig"
)

const (
	// ReleaseSerialFilename stores the highest verified signed release serial
	// under <configBase> for monotonic anti-rollback protection.
	ReleaseSerialFilename = "release_serial.json"
	maxReleaseSerialBytes = 4 << 10 // 4 KiB
)

// ReleaseSerialState records the highest verified client release serial and
// version observed on this computer.
type ReleaseSerialState struct {
	Serial  uint64 `json:"serial"`
	Version string `json:"version"`
}

// LoadReleaseSerial loads <configBase>/release_serial.json, failing closed on
// symlinks, oversized files, or corrupted metadata. A missing file returns a
// zero ReleaseSerialState and nil error.
func LoadReleaseSerial(configBase string) (ReleaseSerialState, error) {
	if strings.TrimSpace(configBase) == "" {
		return ReleaseSerialState{}, nil
	}
	path := filepath.Join(configBase, ReleaseSerialFilename)
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ReleaseSerialState{}, nil
		}
		return ReleaseSerialState{}, clierr.Errorf("cannot inspect %s: %v", path, err)
	}
	if !fi.Mode().IsRegular() {
		return ReleaseSerialState{}, clierr.Errorf("refusing non-regular release serial state file %s", path)
	}
	if fi.Size() > maxReleaseSerialBytes {
		return ReleaseSerialState{}, clierr.Errorf("release serial state %s exceeds size limit", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return ReleaseSerialState{}, clierr.Errorf("cannot read %s: %v", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReleaseSerialBytes+1))
	if err != nil {
		return ReleaseSerialState{}, clierr.Errorf("cannot read %s: %v", path, err)
	}
	if int64(len(data)) > maxReleaseSerialBytes {
		return ReleaseSerialState{}, clierr.Errorf("release serial state %s exceeds size limit", path)
	}
	var st ReleaseSerialState
	if err := json.Unmarshal(data, &st); err != nil {
		return ReleaseSerialState{}, clierr.Errorf("corrupt release serial state in %s: %v", path, err)
	}
	if st.Serial == 0 {
		return ReleaseSerialState{}, clierr.Errorf("invalid release serial 0 in %s", path)
	}
	if _, err := releasesig.ValidateManifestVersion(st.Version); err != nil {
		return ReleaseSerialState{}, clierr.Errorf("invalid release version in %s: %v", path, err)
	}
	return st, nil
}

// SaveReleaseSerial atomically writes <configBase>/release_serial.json with mode 0600.
func SaveReleaseSerial(configBase string, st ReleaseSerialState) error {
	if strings.TrimSpace(configBase) == "" {
		return nil
	}
	if st.Serial == 0 {
		return clierr.Errorf("refusing to persist zero release serial")
	}
	if _, err := releasesig.ValidateManifestVersion(st.Version); err != nil {
		return clierr.Errorf("refusing to persist invalid release version: %v", err)
	}
	if err := os.MkdirAll(configBase, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return fsutil.WriteFileAtomic(filepath.Join(configBase, ReleaseSerialFilename), raw, 0o600)
}

func normalizeCurrentVersion(raw string) string {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if v == "" || v == "dev" {
		return ""
	}
	return v
}

// CheckManifestAntiRollback enforces monotonic release serial and version
// ordering across all update sources (GitHub Releases, --pen, custom URL)
// unless allowDowngrade is explicitly set.
func CheckManifestAntiRollback(manifest VerifiedManifest, local ReleaseSerialState, currentVersion string, allowDowngrade bool) error {
	if manifest.Serial == 0 || manifest.Version == "" {
		return clierr.Errorf("release manifest missing signed version or serial metadata; refusing update")
	}
	if allowDowngrade {
		return nil
	}
	curVer := normalizeCurrentVersion(currentVersion)
	if local.Serial > 0 {
		if manifest.Serial < local.Serial {
			return clierr.Errorf("refusing release rollback: signed manifest serial %d (%s) is older than installed serial %d (%s).\n"+
				"  Pass --allow-downgrade to override intentionally.",
				manifest.Serial, manifest.Version, local.Serial, local.Version)
		}
		if manifest.Serial == local.Serial {
			if local.Version != "" && manifest.Version != local.Version {
				return clierr.Errorf("refusing conflicting release at serial %d: signed manifest version %s does not match installed %s.\n"+
					"  Pass --allow-downgrade to override intentionally.",
					manifest.Serial, manifest.Version, local.Version)
			}
			if curVer != "" && manifest.Version != curVer {
				if cmp, ok := CompareReleaseVersions(manifest.Version, curVer); !ok || cmp < 0 {
					return clierr.Errorf("refusing release downgrade at equal serial %d (%s -> %s).\n"+
						"  Pass --allow-downgrade to override intentionally.",
						manifest.Serial, curVer, manifest.Version)
				}
			}
		}
	}
	if curVer != "" {
		if cmp, ok := CompareReleaseVersions(manifest.Version, curVer); ok && cmp < 0 {
			return clierr.Errorf("refusing release downgrade from %s to %s (serial %d).\n"+
				"  Pass --allow-downgrade to override intentionally.",
				curVer, manifest.Version, manifest.Serial)
		}
	}
	return nil
}
