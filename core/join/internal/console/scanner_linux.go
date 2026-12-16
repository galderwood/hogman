//go:build linux

package console

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/share"
)

var ssProcRE = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)

func resolveLinuxBin(candidates ...string) string {
	for _, c := range candidates {
		if strings.HasPrefix(c, "/") {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return candidates[len(candidates)-1]
}

// DiscoverLocalServers enumerates listening TCP servers on Linux via `ss -tlnpH`.
func DiscoverLocalServers(ctx context.Context, excludePorts map[int]bool, shares []ActiveShareRef, includeAll bool) []LocalServer {
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	ssBin := resolveLinuxBin("/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "ss")
	out, err := exec.CommandContext(tctx, ssBin, "-tlnpH").Output()
	if err != nil && len(out) == 0 {
		return fallbackDiscoverLinux(excludePorts, shares)
	}
	raw := ParseSSOutput(string(out))
	return AggregateListeners(raw, excludePorts, shares, includeAll)
}

// DiscoverLocalUDPServers enumerates unconnected listening UDP endpoints in
// 1024..49151 on Linux via `ss -ulnpH`.
func DiscoverLocalUDPServers(ctx context.Context, excludePorts map[int]bool, includeAll bool) []LocalServer {
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	ssBin := resolveLinuxBin("/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "ss")
	out, err := exec.CommandContext(tctx, ssBin, "-ulnpH").Output()
	if err != nil && len(out) == 0 {
		return []LocalServer{}
	}
	raw := ParseSSUDPOutput(string(out))
	return AggregateUDPListeners(raw, excludePorts, includeAll)
}

// ParseSSOutput parses `ss -tlnpH` output into RawListener entries.
func ParseSSOutput(text string) []RawListener {
	var out []RawListener
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr := fields[3]
		var proc string
		var pid int
		if len(fields) >= 6 {
			rest := strings.Join(fields[5:], " ")
			if m := ssProcRE.FindStringSubmatch(rest); m != nil {
				proc = m[1]
				pid, _ = strconv.Atoi(m[2])
			}
		}
		out = append(out, RawListener{
			PID:     pid,
			Process: proc,
			Addr:    addr,
		})
	}
	return out
}

func fallbackDiscoverLinux(excludePorts map[int]bool, shares []ActiveShareRef) []LocalServer {
	ports := share.DiscoverLocalPorts(excludePorts)
	raw := make([]RawListener, 0, len(ports))
	for _, p := range ports {
		raw = append(raw, RawListener{
			Process:     p.Label,
			Port:        p.Port,
			IPv6Only:    p.Host == "::1",
			UnknownBind: true,
		})
	}
	return AggregateListeners(raw, excludePorts, shares, true)
}
