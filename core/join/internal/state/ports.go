package state

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

const (
	maxInternalAddrFileBytes = 256

	// DashboardAddrFilename records the active local dashboard loopback HTTP listener.
	DashboardAddrFilename = "dashboard.addr"
	// ConsoleAddrFilename records the active local server console loopback HTTP listener.
	ConsoleAddrFilename = "console.addr"
)

// IsReservedGamePort reports whether port is a well-known game server port
// inside [PortMin, PortMax] (Minecraft Bedrock 19132/19133, Minecraft Java
// 25565) that dynamic Hogman agent proxy allocation must skip.
func IsReservedGamePort(port int) bool {
	switch port {
	case 19132, 19133, 25565:
		return true
	default:
		return false
	}
}

// PickAgentProxyPort selects a free loopback TCP port in [PortMin, PortMax]
// starting from a cryptographically random offset, skipping IsReservedGamePort.
func PickAgentProxyPort() (int, error) {
	return pickAgentProxyPortInRange(PortMin, PortMax, probeLoopbackTCPPort)
}

// PickAgentProxyAddr selects a free "127.0.0.1:<port>" address in
// [PortMin, PortMax] while skipping common game server ports (19132, 19133, 25565).
func PickAgentProxyAddr() (string, error) {
	port, err := PickAgentProxyPort()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("127.0.0.1:%d", port), nil
}

func probeLoopbackTCPPort(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func pickAgentProxyPortInRange(minPort, maxPort int, probe func(int) bool) (int, error) {
	if minPort < 1 || maxPort > 65535 || minPort > maxPort {
		return 0, fmt.Errorf("state: invalid proxy port range %d-%d", minPort, maxPort)
	}
	span := maxPort - minPort + 1
	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return 0, fmt.Errorf("state: pick proxy port: %w", err)
	}
	start := int(binary.BigEndian.Uint32(rb[:]) % uint32(span))
	for i := range span {
		port := minPort + (start+i)%span
		if IsReservedGamePort(port) {
			continue
		}
		if probe(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("state: no free local port in %d-%d", minPort, maxPort)
}

// WriteLoopbackAddrFile atomically writes a validated "127.0.0.1:<port>\n"
// internal listener address file with 0600 permissions, refusing symlinks or
// non-regular files at path and symlinks or non-directories at its parent.
func WriteLoopbackAddrFile(path, addr string) error {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." || cleanPath == string(filepath.Separator) {
		return errors.New("state: loopback addr file path is required")
	}
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." {
		return fmt.Errorf("state: invalid loopback addr file path %q", path)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("state: loopback addr %q must be 127.0.0.1:<port>", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("state: loopback addr %q port must be in 1..65535", addr)
	}

	parent := filepath.Dir(cleanPath)
	if fi, err := os.Lstat(parent); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("state: refusing symlink or non-directory parent for %s", base)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
			return fmt.Errorf("state: create parent dir for %s: %w", base, mkErr)
		}
		if fi2, statErr := os.Lstat(parent); statErr != nil || fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
			return fmt.Errorf("state: invalid parent dir for %s", base)
		}
	} else {
		return fmt.Errorf("state: stat parent dir for %s: %w", base, err)
	}

	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("state: refusing symlink or non-regular %s", base)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("state: stat %s: %w", base, err)
	}

	content := []byte(fmt.Sprintf("127.0.0.1:%d\n", port))
	return fsutil.WriteFileAtomic(cleanPath, content, 0o600)
}

// RemoveLoopbackAddrFile safely removes a regular loopback addr file written
// by WriteLoopbackAddrFile, ignoring missing files and refusing symlinks.
func RemoveLoopbackAddrFile(path string) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." || cleanPath == string(filepath.Separator) {
		return
	}
	if pfi, err := os.Lstat(filepath.Dir(cleanPath)); err != nil || pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return
	}
	fi, err := os.Lstat(cleanPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return
	}
	_ = os.Remove(cleanPath)
}

type internalAddrFileSpec struct {
	name      string
	allowUnix bool
}

var internalAddrFileSpecs = []internalAddrFileSpec{
	{name: "proxy.addr", allowUnix: false},
	{name: "penlock.addr", allowUnix: true},
	{name: ConsoleAddrFilename, allowUnix: false},
	{name: DashboardAddrFilename, allowUnix: false},
	{name: "hostd.addr", allowUnix: true},
}

// CollectInstalledInternalPorts dynamically collects all locally configured
// Hogman proxy, console, dashboard, and IPC loopback ports across installed
// pens and hostd state under root (defaulting to ConfigBase() when root is
// empty). Best-effort: ignores malformed/symlinked addr files. Security-sensitive
// admission paths (such as hostd port-share validation) should call
// CollectInstalledInternalPortsStrict to fail closed on corrupt/symlinked files.
func CollectInstalledInternalPorts(root string) map[uint16]bool {
	ports, _ := collectInstalledInternalPorts(false, root)
	return ports
}

// CollectInstalledInternalPortsStrict scans every provided root (defaulting to
// ConfigBase() when no non-empty roots are supplied) plus its symmetric sibling
// ("hogman" <-> "hogman-hosts") and child directories, returning all discovered
// internal loopback ports. It fails closed (returns a non-nil error) if any
// discovered internal *.addr file (proxy.addr, penlock.addr, console.addr,
// dashboard.addr, hostd.addr) is a symlink/non-regular file, oversized (>256B),
// unreadable, or contains malformed/non-loopback content.
func CollectInstalledInternalPortsStrict(roots ...string) (map[uint16]bool, error) {
	return collectInstalledInternalPorts(true, roots...)
}

func collectInstalledInternalPorts(strict bool, roots ...string) (map[uint16]bool, error) {
	ports := make(map[uint16]bool)
	var cleanRoots []string
	for _, r := range roots {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			cleanRoots = append(cleanRoots, filepath.Clean(trimmed))
		}
	}
	if len(cleanRoots) == 0 {
		if cfgBase := strings.TrimSpace(ConfigBase()); cfgBase != "" {
			cleanRoots = append(cleanRoots, filepath.Clean(cfgBase))
		}
	}
	if len(cleanRoots) == 0 {
		return ports, nil
	}

	checkedDirs := make(map[string]bool)
	inspectAddrFiles := func(dir string) error {
		if dir == "" {
			return nil
		}
		cleanDir := filepath.Clean(dir)
		if checkedDirs[cleanDir] {
			return nil
		}
		checkedDirs[cleanDir] = true
		for _, spec := range internalAddrFileSpecs {
			p, err := readInternalLoopbackAddrPortStrict(filepath.Join(cleanDir, spec.name), spec.allowUnix)
			if err != nil {
				if strict {
					return err
				}
				continue
			}
			if p > 0 {
				ports[p] = true
			}
		}
		return nil
	}

	scannedBases := make(map[string]bool)
	scanConfigBase := func(base string) error {
		if base == "" {
			return nil
		}
		cleanBase := filepath.Clean(base)
		if scannedBases[cleanBase] {
			return nil
		}
		fi, err := os.Lstat(cleanBase)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil
		}
		scannedBases[cleanBase] = true

		for _, pen := range ScanInstalledPens(cleanBase).Pens {
			if pen.Config != nil {
				if p := parseLoopbackPort(pen.Config.ProxyAddr); p > 0 {
					ports[p] = true
				}
			}
			if err := inspectAddrFiles(pen.Dir); err != nil {
				return err
			}
		}
		if err := inspectAddrFiles(cleanBase); err != nil {
			return err
		}
		entries, err := os.ReadDir(cleanBase)
		if err != nil {
			return nil
		}
		for _, ent := range entries {
			if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") || ent.Type()&os.ModeSymlink != 0 {
				continue
			}
			if err := inspectAddrFiles(filepath.Join(cleanBase, ent.Name())); err != nil {
				return err
			}
		}
		return nil
	}

	for _, cleanRoot := range cleanRoots {
		// Scan root directly (standard ConfigBase(), HostsBase(), or test root).
		if err := scanConfigBase(cleanRoot); err != nil {
			return nil, err
		}

		// Inspect symmetric sibling directories:
		//   <parent>/hogman       <-> <parent>/hogman-hosts
		//   <parent>/hogman-hosts <-> <parent>/hogman
		if parent := filepath.Dir(cleanRoot); parent != "" && parent != cleanRoot {
			switch filepath.Base(cleanRoot) {
			case "hogman":
				if err := scanConfigBase(HostsBaseIn(parent)); err != nil {
					return nil, err
				}
			case "hogman-hosts":
				if err := scanConfigBase(filepath.Join(parent, "hogman")); err != nil {
					return nil, err
				}
			default:
				if err := inspectAddrFiles(HostsBaseIn(parent)); err != nil {
					return nil, err
				}
			}
		}

		// Also inspect child hogman-hosts/ and hogman/ when root is a parent config dir.
		if err := scanConfigBase(HostsBaseIn(cleanRoot)); err != nil {
			return nil, err
		}
		if subHogman := filepath.Join(cleanRoot, "hogman"); subHogman != cleanRoot {
			if err := scanConfigBase(subHogman); err != nil {
				return nil, err
			}
		}
	}

	return ports, nil
}

func readInternalLoopbackAddrPortStrict(path string, allowUnix bool) (uint16, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("state: stat %s: %w", filepath.Base(path), err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("state: refusing symlink or non-regular %s", filepath.Base(path))
	}
	if fi.Size() > maxInternalAddrFileBytes {
		return 0, fmt.Errorf("state: %s exceeds %d-byte limit", filepath.Base(path), maxInternalAddrFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("state: open %s: %w", filepath.Base(path), err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxInternalAddrFileBytes+1))
	if err != nil {
		return 0, fmt.Errorf("state: read %s: %w", filepath.Base(path), err)
	}
	if len(raw) > maxInternalAddrFileBytes {
		return 0, fmt.Errorf("state: %s exceeds %d-byte limit", filepath.Base(path), maxInternalAddrFileBytes)
	}
	endpoint := strings.TrimSpace(string(raw))
	if endpoint == "" {
		return 0, fmt.Errorf("state: %s is empty", filepath.Base(path))
	}
	low := strings.ToLower(endpoint)
	if strings.HasPrefix(low, "unix:") {
		if !allowUnix {
			return 0, fmt.Errorf("state: unexpected unix endpoint in %s", filepath.Base(path))
		}
		sock := strings.TrimSpace(endpoint[len("unix:"):])
		if sock == "" {
			return 0, fmt.Errorf("state: empty unix socket path in %s", filepath.Base(path))
		}
		return 0, nil
	}
	if strings.HasPrefix(low, "tcp://") {
		endpoint = endpoint[len("tcp://"):]
	} else if strings.HasPrefix(low, "tcp:") {
		endpoint = endpoint[len("tcp:"):]
	}
	p := parseLoopbackPort(endpoint)
	if p == 0 {
		return 0, fmt.Errorf("state: unparseable or non-loopback endpoint in %s", filepath.Base(path))
	}
	return p, nil
}

func parseLoopbackPort(endpoint string) uint16 {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil || portStr == "" {
		return 0
	}
	if !strings.EqualFold(host, "localhost") {
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsLoopback() {
			return 0
		}
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return uint16(p)
}
