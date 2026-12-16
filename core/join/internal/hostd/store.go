package hostd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	// HostConfigVersion is the current schema version for hostd.json.
	HostConfigVersion = 1
	// PenConfigVersion is the current schema version for <zone>/pen.json.
	PenConfigVersion = 1
	// MaxConfigFileBytes caps hostd.json and pen.json size to prevent memory abuse.
	MaxConfigFileBytes = 256 << 10 // 256 KiB
)

// HostConfig holds top-level multi-pen daemon configuration in <base>/hostd.json.
type HostConfig struct {
	Version    int    `json:"version"`
	PrimaryPen string `json:"primary_pen,omitempty"`
}

// PenConfig holds one connected pen's non-secret configuration in <base>/<zone>/pen.json.
// It intentionally never stores auth keys, setup codes, or Pen Lock / TKA signing keys.
type PenConfig struct {
	Version            int             `json:"version"`
	Zone               string          `json:"zone"`
	LoginServer        string          `json:"login_server"`
	DNSServer          string          `json:"dns_server,omitempty"`
	Hostname           string          `json:"hostname,omitempty"`
	ControlCA          string          `json:"control_ca,omitempty"`
	PenLocked          bool            `json:"pen_locked"`
	OwnerMemberUID     string          `json:"owner_member_uid,omitempty"`
	ConsoleFQDN        string          `json:"console_fqdn,omitempty"`
	ConsoleEnabled     bool            `json:"console_enabled"`
	PendingConsole     bool            `json:"pending_console,omitempty"`
	PendingConsoleNote string          `json:"pending_console_note,omitempty"`
	Shares             []ShareSpec     `json:"shares,omitempty"`
	PortShares         []PortShareSpec `json:"port_shares,omitempty"`
}

// SaveHostConfig validates and atomically persists <base>/hostd.json (0600) in
// a 0700 owner-restricted directory, refusing symlinks.
func SaveHostConfig(base string, cfg *HostConfig) error {
	if strings.TrimSpace(base) == "" {
		return errors.New("hostd: hosts base directory is required")
	}
	if cfg == nil {
		return errors.New("hostd: host config is required")
	}
	out := *cfg
	if out.Version == 0 {
		out.Version = HostConfigVersion
	}
	if out.Version != HostConfigVersion {
		return fmt.Errorf("hostd: unsupported host config version %d", out.Version)
	}
	if strings.TrimSpace(out.PrimaryPen) != "" {
		z, err := lifecycleNormalizeZone(out.PrimaryPen)
		if err != nil {
			return err
		}
		out.PrimaryPen = z
	} else {
		out.PrimaryPen = ""
	}

	cleanBase := filepath.Clean(base)
	if err := storeCheckNotSymlinkIfExists(cleanBase, true); err != nil {
		return err
	}
	target := filepath.Join(cleanBase, state.HostConfigFilename)
	if err := storeCheckNotSymlinkIfExists(target, false); err != nil {
		return err
	}
	if err := os.MkdirAll(cleanBase, 0o700); err != nil {
		return err
	}
	if err := fsutil.RestrictOwnerOnly(cleanBase); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxConfigFileBytes {
		return fmt.Errorf("hostd: %s exceeds %d byte limit", state.HostConfigFilename, MaxConfigFileBytes)
	}
	return fsutil.WriteFileAtomic(target, raw, 0o600)
}

// LoadHostConfig strictly reads and validates <base>/hostd.json.
// Returns os.ErrNotExist when the base directory or file does not exist.
func LoadHostConfig(base string) (*HostConfig, error) {
	if strings.TrimSpace(base) == "" {
		return nil, errors.New("hostd: hosts base directory is required")
	}
	cleanBase := filepath.Clean(base)
	if err := storeCheckDirStrict(cleanBase); err != nil {
		return nil, err
	}
	data, err := storeReadRegularFile(filepath.Join(cleanBase, state.HostConfigFilename), MaxConfigFileBytes)
	if err != nil {
		return nil, err
	}
	var cfg HostConfig
	if err := storeDecodeJSON(data, &cfg, state.HostConfigFilename); err != nil {
		return nil, err
	}
	if cfg.Version != HostConfigVersion {
		return nil, fmt.Errorf("hostd: unsupported %s version %d", state.HostConfigFilename, cfg.Version)
	}
	if cfg.PrimaryPen != "" {
		z, err := lifecycleNormalizeZone(cfg.PrimaryPen)
		if err != nil || z != cfg.PrimaryPen {
			return nil, fmt.Errorf("%w: non-canonical primary_pen %q", ErrInvalidZone, cfg.PrimaryPen)
		}
	}
	return &cfg, nil
}

// SavePenConfig validates and atomically persists <base>/<zone>/pen.json (0600)
// in a 0700 owner-restricted directory, enforcing Option A console invariants
// and refusing symlinks.
func SavePenConfig(base string, cfg *PenConfig) error {
	if strings.TrimSpace(base) == "" {
		return errors.New("hostd: hosts base directory is required")
	}
	if cfg == nil {
		return errors.New("hostd: pen config is required")
	}
	out, err := storeNormalizePenConfig(cfg, false)
	if err != nil {
		return err
	}

	cleanBase := filepath.Clean(base)
	if err := storeCheckNotSymlinkIfExists(cleanBase, true); err != nil {
		return err
	}
	penDir, err := state.HostPenDir(cleanBase, out.Zone)
	if err != nil {
		return err
	}
	if err := storeCheckNotSymlinkIfExists(penDir, true); err != nil {
		return err
	}
	target := filepath.Join(penDir, state.HostPenConfigFilename)
	if err := storeCheckNotSymlinkIfExists(target, false); err != nil {
		return err
	}
	if err := os.MkdirAll(cleanBase, 0o700); err != nil {
		return err
	}
	if err := fsutil.RestrictOwnerOnly(cleanBase); err != nil {
		return err
	}
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		return err
	}
	if err := fsutil.RestrictOwnerOnly(penDir); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxConfigFileBytes {
		return fmt.Errorf("hostd: %s exceeds %d byte limit", state.HostPenConfigFilename, MaxConfigFileBytes)
	}
	return fsutil.WriteFileAtomic(target, raw, 0o600)
}

// LoadPenConfig strictly reads and validates <base>/<zone>/pen.json.
// Returns os.ErrNotExist when the directory or file does not exist.
func LoadPenConfig(base, zone string) (*PenConfig, error) {
	if strings.TrimSpace(base) == "" {
		return nil, errors.New("hostd: hosts base directory is required")
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return nil, err
	}
	cleanBase := filepath.Clean(base)
	if err := storeCheckDirStrict(cleanBase); err != nil {
		return nil, err
	}
	penDir, err := state.HostPenDir(cleanBase, normZone)
	if err != nil {
		return nil, err
	}
	if err := storeCheckDirStrict(penDir); err != nil {
		return nil, err
	}
	data, err := storeReadRegularFile(filepath.Join(penDir, state.HostPenConfigFilename), MaxConfigFileBytes)
	if err != nil {
		return nil, err
	}
	var cfg PenConfig
	if err := storeDecodeJSON(data, &cfg, state.HostPenConfigFilename); err != nil {
		return nil, err
	}
	if cfg.Zone != normZone {
		return nil, fmt.Errorf("%w: %s zone %q does not match directory %q", ErrInvalidZone, state.HostPenConfigFilename, cfg.Zone, normZone)
	}
	validated, err := storeNormalizePenConfig(&cfg, true)
	if err != nil {
		return nil, err
	}
	return validated, nil
}

// LoadAllLifecycle loads hostd.json and all connected pens under base, returning
// the validated LifecycleState and per-pen configs. Returns an empty state when
// base does not yet exist; fails closed on any symlink, corrupt file, or
// invariant violation.
func LoadAllLifecycle(base string) (*LifecycleState, map[string]*PenConfig, error) {
	if strings.TrimSpace(base) == "" {
		return nil, nil, errors.New("hostd: hosts base directory is required")
	}
	cleanBase := filepath.Clean(base)
	if err := storeCheckDirStrict(cleanBase); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewLifecycleState(), map[string]*PenConfig{}, nil
		}
		return nil, nil, err
	}

	// Refuse any non-dot symlink inside base so symlink-swapped pen dirs fail closed.
	entries, err := os.ReadDir(cleanBase)
	if err != nil {
		return nil, nil, err
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		if ent.Type()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("hostd: refusing symlink entry %q in hosts base", name)
		}
	}

	hostCfg, err := LoadHostConfig(cleanBase)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		hostCfg = &HostConfig{Version: HostConfigVersion}
	}

	penDirs := state.AllHostPensIn(cleanBase)
	configs := make(map[string]*PenConfig, len(penDirs))
	ls := NewLifecycleState()
	ls.PrimaryPen = hostCfg.PrimaryPen

	for _, dir := range penDirs {
		zone := filepath.Base(dir)
		penCfg, err := LoadPenConfig(cleanBase, zone)
		if err != nil {
			return nil, nil, err
		}
		configs[zone] = penCfg

		shares := make(map[string]ShareSpec, len(penCfg.Shares))
		for _, sh := range penCfg.Shares {
			shares[sh.FQDN] = sh
		}
		portShares := make(map[string]PortShareSpec, len(penCfg.PortShares))
		for _, ps := range penCfg.PortShares {
			portShares[ps.CanonicalKey()] = ps.Clone()
		}
		ls.Pens[zone] = &PenState{
			Zone:           penCfg.Zone,
			Primary:        hostCfg.PrimaryPen != "" && penCfg.Zone == hostCfg.PrimaryPen,
			PenLocked:      penCfg.PenLocked,
			OwnerMemberUID: penCfg.OwnerMemberUID,
			ConsoleFQDN:    penCfg.ConsoleFQDN,
			ConsoleEnabled: penCfg.ConsoleEnabled,
			Shares:         shares,
			PortShares:     portShares,
		}
	}

	if err := ls.CheckInvariants(); err != nil {
		return nil, nil, err
	}
	return ls, configs, nil
}

func storeNormalizePenConfig(cfg *PenConfig, strictLoad bool) (*PenConfig, error) {
	out := *cfg
	if !strictLoad && out.Version == 0 {
		out.Version = PenConfigVersion
	}
	if out.Version != PenConfigVersion {
		return nil, fmt.Errorf("hostd: unsupported %s version %d", state.HostPenConfigFilename, out.Version)
	}
	zone, err := lifecycleNormalizeZone(out.Zone)
	if err != nil {
		return nil, err
	}
	if strictLoad && out.Zone != zone {
		return nil, fmt.Errorf("%w: non-canonical zone %q", ErrInvalidZone, out.Zone)
	}
	out.Zone = zone
	out.OwnerMemberUID = strings.TrimSpace(out.OwnerMemberUID)

	if out.ConsoleEnabled {
		if !out.PenLocked {
			return nil, fmt.Errorf("%w: %s", ErrPenLockRequiredForConsole, zone)
		}
		if out.OwnerMemberUID == "" {
			return nil, fmt.Errorf("%w: %s", ErrOwnerMemberUIDRequired, zone)
		}
		if strictLoad && out.PendingConsole {
			return nil, fmt.Errorf("%w: pending_console cannot be set when console_enabled is true", ErrInvariantViolation)
		}
		normConsole, err := lifecycleNormalizeFQDN(out.ConsoleFQDN, zone)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConsoleFQDN, err)
		}
		if strictLoad && out.ConsoleFQDN != normConsole {
			return nil, fmt.Errorf("%w: non-canonical console_fqdn %q", ErrInvalidConsoleFQDN, out.ConsoleFQDN)
		}
		out.ConsoleFQDN = normConsole
		out.PendingConsole = false
		out.PendingConsoleNote = ""
	} else {
		if strings.TrimSpace(out.ConsoleFQDN) != "" {
			return nil, fmt.Errorf("%w: console_fqdn %q must be empty when console_enabled is false", ErrInvalidConsoleFQDN, out.ConsoleFQDN)
		}
		out.ConsoleFQDN = ""
		if out.PendingConsole {
			if !out.PenLocked {
				return nil, fmt.Errorf("%w: %s", ErrPenLockRequiredForConsole, zone)
			}
			if out.OwnerMemberUID == "" {
				return nil, fmt.Errorf("%w: %s", ErrOwnerMemberUIDRequired, zone)
			}
			out.PendingConsoleNote = strings.TrimSpace(out.PendingConsoleNote)
		} else {
			out.PendingConsoleNote = ""
		}
	}

	if len(out.Shares) > 0 {
		seen := make(map[string]struct{}, len(out.Shares))
		shares := make([]ShareSpec, 0, len(out.Shares))
		for _, sh := range out.Shares {
			normFQDN, err := lifecycleNormalizeFQDN(sh.FQDN, zone)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
			}
			if strictLoad && sh.FQDN != normFQDN {
				return nil, fmt.Errorf("%w: non-canonical share fqdn %q", ErrInvalidShareFQDN, sh.FQDN)
			}
			expectedName := strings.TrimSuffix(normFQDN, "."+zone)
			if strictLoad {
				if sh.Name != expectedName {
					return nil, fmt.Errorf("%w: share %s has mismatched name %q (expected %q)", ErrInvalidShareSpec, normFQDN, sh.Name, expectedName)
				}
			} else {
				trimmedName := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sh.Name)), "."), "."+zone)
				if trimmedName != "" && trimmedName != expectedName {
					return nil, fmt.Errorf("%w: share %s has mismatched name %q (expected %q)", ErrInvalidShareSpec, normFQDN, sh.Name, expectedName)
				}
				sh.Name = expectedName
			}
			normSubPen, err := validateShareSubPenFQDN(sh.SubPen, normFQDN, zone, strictLoad)
			if err != nil {
				return nil, fmt.Errorf("%w: share %s: %v", ErrInvalidShareSpec, normFQDN, err)
			}
			sh.SubPen = normSubPen
			if out.ConsoleFQDN != "" && strings.EqualFold(normFQDN, out.ConsoleFQDN) {
				return nil, fmt.Errorf("%w: share %s collides with console_fqdn", ErrShareAlreadyExists, normFQDN)
			}
			if _, dup := seen[normFQDN]; dup {
				return nil, fmt.Errorf("%w: duplicate share %s", ErrShareAlreadyExists, normFQDN)
			}
			normPin, normCA, normSNI, err := share.ValidateUpstreamTLSOptions(
				sh.Target,
				sh.Folder,
				sh.UpstreamCertSHA256,
				sh.UpstreamCAPEM,
				sh.UpstreamServerName,
			)
			if err != nil {
				return nil, fmt.Errorf("%w: share %s: %v", ErrInvalidShareSpec, normFQDN, err)
			}
			if strictLoad {
				if sh.UpstreamCertSHA256 != normPin {
					return nil, fmt.Errorf("%w: share %s has non-canonical upstream_cert_sha256", ErrInvalidShareSpec, normFQDN)
				}
				if sh.UpstreamCAPEM != normCA {
					return nil, fmt.Errorf("%w: share %s has non-canonical upstream_ca_pem", ErrInvalidShareSpec, normFQDN)
				}
				if sh.UpstreamServerName != normSNI {
					return nil, fmt.Errorf("%w: share %s has non-canonical upstream_servername", ErrInvalidShareSpec, normFQDN)
				}
			}
			seen[normFQDN] = struct{}{}
			sh.FQDN = normFQDN
			sh.UpstreamCertSHA256 = normPin
			sh.UpstreamCAPEM = normCA
			sh.UpstreamServerName = normSNI
			shares = append(shares, sh)
		}
		sort.Slice(shares, func(i, j int) bool { return shares[i].FQDN < shares[j].FQDN })
		out.Shares = shares
	} else {
		out.Shares = nil
	}

	if len(out.PortShares) > 0 {
		seenPS := make(map[string]struct{}, len(out.PortShares))
		portShares := make([]PortShareSpec, 0, len(out.PortShares))
		configuredSubPens := make(map[string]struct{})
		for _, sh := range out.Shares {
			if sh.SubPen != "" {
				configuredSubPens[sh.SubPen] = struct{}{}
			}
		}
		for _, ps := range out.PortShares {
			normPS, err := normalizePortShareSpec(ps, strictLoad)
			if err != nil {
				return nil, err
			}
			key := normPS.CanonicalKey()
			if _, dup := seenPS[key]; dup {
				return nil, fmt.Errorf("%w: duplicate port share %s", ErrPortShareAlreadyExists, key)
			}
			seenPS[key] = struct{}{}
			if normPS.SubPen != "" {
				configuredSubPens[normPS.SubPen] = struct{}{}
			}
			portShares = append(portShares, normPS)
		}
		for _, ps := range portShares {
			if ps.SubPen == "" {
				if err := checkParentPortShareSubPenCollision(ps.Name, func(slug string) bool {
					_, ok := configuredSubPens[slug]
					return ok
				}); err != nil {
					return nil, err
				}
			}
		}
		sort.Slice(portShares, func(i, j int) bool {
			return portShares[i].CanonicalKey() < portShares[j].CanonicalKey()
		})
		out.PortShares = portShares
	} else {
		out.PortShares = nil
	}

	return &out, nil
}

func storeCheckNotSymlinkIfExists(path string, wantDir bool) error {
	lfi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("hostd: refusing symlink %s", filepath.Base(path))
	}
	if wantDir && !lfi.IsDir() {
		return fmt.Errorf("hostd: refusing non-directory %s", filepath.Base(path))
	}
	if !wantDir && !lfi.Mode().IsRegular() {
		return fmt.Errorf("hostd: refusing non-regular file %s", filepath.Base(path))
	}
	return nil
}

func storeCheckDirStrict(path string) error {
	lfi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("hostd: refusing symlink directory %s", filepath.Base(path))
	}
	if !lfi.IsDir() {
		return fmt.Errorf("hostd: refusing non-directory %s", filepath.Base(path))
	}
	return nil
}

func storeReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("hostd: refusing symlink %s", filepath.Base(path))
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("hostd: refusing non-regular file %s", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("hostd: %s changed during open", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("hostd: %s exceeds %d byte limit", filepath.Base(path), maxBytes)
	}
	return data, nil
}

func storeDecodeJSON(data []byte, dst any, label string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("hostd: decode %s: %w", label, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("hostd: trailing data in %s", label)
	}
	return nil
}
