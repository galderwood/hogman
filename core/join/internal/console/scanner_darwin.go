//go:build darwin

package console

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/share"
)

func resolveBin(candidates ...string) string {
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

// DiscoverLocalServers enumerates listening TCP servers on macOS using lsof -F
// (no root required) and enriches generic interpreter names with ps command lines.
func DiscoverLocalServers(ctx context.Context, excludePorts map[int]bool, shares []ActiveShareRef, includeAll bool) []LocalServer {
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	lsofBin := resolveBin("/usr/sbin/lsof", "lsof")
	out, err := exec.CommandContext(tctx, lsofBin, "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn").Output()
	if err != nil && len(out) == 0 {
		return fallbackDiscover(excludePorts, shares)
	}
	raw := ParseLsofOutput(string(out))
	enrichDarwinCommands(tctx, raw)
	return AggregateListeners(raw, excludePorts, shares, includeAll)
}

// DiscoverLocalUDPServers enumerates unconnected listening UDP endpoints in
// 1024..49151 on macOS using `lsof -nP -iUDP -F pcn` (no root required).
func DiscoverLocalUDPServers(ctx context.Context, excludePorts map[int]bool, includeAll bool) []LocalServer {
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	lsofBin := resolveBin("/usr/sbin/lsof", "lsof")
	out, err := exec.CommandContext(tctx, lsofBin, "-nP", "-iUDP", "-F", "pcn").Output()
	if err != nil && len(out) == 0 {
		return []LocalServer{}
	}
	raw := ParseLsofUDPOutput(string(out))
	enrichDarwinCommands(tctx, raw)
	return AggregateUDPListeners(raw, excludePorts, includeAll)
}

// ParseLsofOutput parses `lsof -nP -iTCP -sTCP:LISTEN -F pcn` machine-readable output.
func ParseLsofOutput(text string) []RawListener {
	var (
		out     []RawListener
		curPID  int
		curProc string
	)
	for _, line := range strings.Split(text, "\n") {
		if len(line) < 2 {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p':
			curPID, _ = strconv.Atoi(strings.TrimSpace(val))
			curProc = ""
		case 'c':
			curProc = strings.TrimSpace(val)
		case 'n':
			addr := strings.TrimSpace(val)
			if i := strings.IndexByte(addr, ' '); i > 0 {
				addr = addr[:i]
			}
			out = append(out, RawListener{
				PID:     curPID,
				Process: curProc,
				Addr:    addr,
			})
		}
	}
	return out
}

func enrichDarwinCommands(ctx context.Context, raw []RawListener) {
	pids := make([]string, 0, len(raw))
	seen := make(map[int]bool)
	for _, r := range raw {
		if r.PID <= 0 || seen[r.PID] {
			continue
		}
		seen[r.PID] = true
		pids = append(pids, strconv.Itoa(r.PID))
	}
	if len(pids) == 0 {
		return
	}
	psBin := resolveBin("/bin/ps", "ps")
	out, err := exec.CommandContext(ctx, psBin, "-p", strings.Join(pids, ","), "-o", "pid=,command=").Output()
	if err != nil {
		return
	}
	cmds := make(map[int]string, len(pids))
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp < 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:sp])
		if err != nil {
			continue
		}
		cmds[pid] = strings.TrimSpace(line[sp+1:])
	}
	for i := range raw {
		if cmd, ok := cmds[raw[i].PID]; ok {
			raw[i].Command = cmd
		}
	}
}

func fallbackDiscover(excludePorts map[int]bool, shares []ActiveShareRef) []LocalServer {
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
