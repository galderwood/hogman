package console

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
)

// Exposure describes how widely a listening TCP socket is reachable on the local network.
type Exposure string

const (
	ExposureLoopback Exposure = "loopback"
	ExposureLAN      Exposure = "lan"
	ExposureUnknown  Exposure = "unknown"
)

// ShareRef links a discovered local server to an active Hogman share.
type ShareRef struct {
	Name string `json:"name"`
	Pen  string `json:"pen"`
	Zone string `json:"zone"`
	FQDN string `json:"fqdn"`
	URL  string `json:"url"`
}

// LocalServer represents a listening TCP or UDP server found on this computer.
type LocalServer struct {
	Port            int        `json:"port"`
	Proto           string     `json:"proto,omitempty"`
	GameLabel       string     `json:"game_label,omitempty"`
	Target          string     `json:"target"`
	BindAddrs       []string   `json:"bind_addrs"`
	Exposure        Exposure   `json:"exposure"`
	PID             int        `json:"pid,omitempty"`
	Process         string     `json:"process,omitempty"`
	Label           string     `json:"label"`
	SuggestedName   string     `json:"suggested_name"`
	LockdownTip     string     `json:"lockdown_tip,omitempty"`
	KnownApp        bool       `json:"known_app,omitempty"`
	SystemNoise     bool       `json:"system_noise,omitempty"`
	Blocked         bool       `json:"blocked,omitempty"`
	BlockedReason   string     `json:"blocked_reason,omitempty"`
	DangerousToken  string     `json:"dangerous_token,omitempty"`
	DangerousReason string     `json:"dangerous_reason,omitempty"`
	SharedAs        []ShareRef `json:"shared_as,omitempty"`
}

// RawListener is a single parsed OS listening socket entry before grouping by port.
type RawListener struct {
	PID         int
	Process     string
	Command     string
	Proto       string // "tcp" (default when empty) or "udp"
	Addr        string // raw host:port or [ipv6]:port or *:port (empty for connect-probe fallback)
	PeerAddr    string // optional remote peer endpoint for UDP unconnected filtering
	Port        int    // listening port when UnknownBind is true (probe-only discovery)
	IPv6Only    bool   // true when UnknownBind is true and only [::1] responded to probe
	UnknownBind bool   // true when the bind interface could not be inspected (never classified as verified loopback)
}

const (
	// MinUDPScanPort and MaxUDPScanPort strictly bound optional UDP port scanning.
	MinUDPScanPort = 1024
	MaxUDPScanPort = 49151
)

// isUnconnectedUDPPeer reports whether peer represents an unconnected UDP
// remote endpoint (0.0.0.0:0, 0.0.0.0:*, *:*, [::]:0, [::]:*, :::0, :::*).
func isUnconnectedUDPPeer(peer string) bool {
	s := strings.ToLower(strings.TrimSpace(peer))
	switch s {
	case "", "0.0.0.0:0", "0.0.0.0:*", "*:*", "*:0", "[::]:0", "[::]:*", ":::0", ":::*":
		return true
	default:
		return false
	}
}

var ssUDPProcRE = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)

// ParseLsofUDPOutput parses `lsof -nP -iUDP -F pcn` output and keeps strictly
// unconnected UDP listening sockets (either no `->` peer or peer in
// {0.0.0.0:0, *:*, [::]:0}).
func ParseLsofUDPOutput(text string) []RawListener {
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
			localAddr := addr
			peerAddr := ""
			if left, right, connected := strings.Cut(addr, "->"); connected {
				if !isUnconnectedUDPPeer(right) {
					continue
				}
				localAddr = left
				peerAddr = right
			}
			out = append(out, RawListener{
				PID:      curPID,
				Process:  curProc,
				Proto:    portshare.ProtoUDP,
				Addr:     localAddr,
				PeerAddr: peerAddr,
			})
		}
	}
	return out
}

// ParseSSUDPOutput parses `ss -ulnpH` output and keeps strictly unconnected
// listening UDP endpoints (`UNCONN` state and peer in {0.0.0.0:0, 0.0.0.0:*,
// *:*, [::]:0, [::]:*}).
func ParseSSUDPOutput(text string) []RawListener {
	var out []RawListener
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if !strings.EqualFold(fields[0], "UNCONN") {
			continue
		}
		localAddr := fields[3]
		peerAddr := fields[4]
		if !isUnconnectedUDPPeer(peerAddr) {
			continue
		}
		var proc string
		var pid int
		if len(fields) >= 6 {
			rest := strings.Join(fields[5:], " ")
			if m := ssUDPProcRE.FindStringSubmatch(rest); m != nil {
				proc = m[1]
				pid, _ = strconv.Atoi(m[2])
			}
		}
		out = append(out, RawListener{
			PID:      pid,
			Process:  proc,
			Proto:    portshare.ProtoUDP,
			Addr:     localAddr,
			PeerAddr: peerAddr,
		})
	}
	return out
}

type appSignature struct {
	label         string
	suggestedName string
	lockdownTip   string
}

// dockerAPIPorts and debuggerBlockedPorts are unconditionally refused by the web console.
var dockerAPIPorts = map[int]bool{
	2375: true,
	2376: true,
}

var debuggerBlockedPorts = map[int]bool{
	9222: true, // Chrome DevTools remote debugging protocol
	9229: true, // Node.js V8 inspector
}

// DockerAPIPortBlockedMessage is the canonical refusal message for Docker TCP API ports.
const DockerAPIPortBlockedMessage = "Docker TCP API ports 2375/2376 cannot be shared from the web console"

// DebuggerPortBlockedMessage is the canonical refusal message for browser/runtime debugger ports.
const DebuggerPortBlockedMessage = "Chrome DevTools / Node inspector debugger ports 9222/9229 cannot be shared from the web console"

type dangerousPortInfo struct {
	token  string
	label  string
	reason string
}

// dangerousLoopbackPorts require explicit typed confirmation before sharing from the web console.
var dangerousLoopbackPorts = map[int]dangerousPortInfo{
	631: {
		token:  "631",
		label:  "CUPS printer administration",
		reason: "CUPS (port 631) exposes local printer administration and job controls.",
	},
	2379: {
		token:  "2379",
		label:  "etcd",
		reason: "etcd (port 2379) exposes cluster key-value state and secrets, often without authentication on loopback.",
	},
	5005: {
		token:  "5005",
		label:  "Java JDWP debugger",
		reason: "Java JDWP (port 5005) allows unauthenticated remote code execution in the attached JVM.",
	},
	6060: {
		token:  "6060",
		label:  "Go debug/pprof",
		reason: "Go debug/pprof (port 6060) exposes live memory dumps, goroutines, and runtime profiles.",
	},
	6379: {
		token:  "6379",
		label:  "Redis",
		reason: "Redis (port 6379) often runs unauthenticated on loopback and can expose data or allow command execution.",
	},
	9200: {
		token:  "9200",
		label:  "Elasticsearch",
		reason: "Elasticsearch (port 9200) exposes cluster data and management APIs, often without authentication on loopback.",
	},
	27017: {
		token:  "27017",
		label:  "MongoDB",
		reason: "MongoDB (port 27017) often runs unauthenticated on loopback and exposes direct database access.",
	},
}

const dangerousPprofToken = "/debug/pprof"
const dangerousPprofReason = "Go /debug/pprof endpoints expose live memory dumps, goroutines, and runtime internals."

func hardBlockedPortInfo(port int) (code, msg string, blocked bool) {
	if dockerAPIPorts[port] {
		return "docker_api_blocked", DockerAPIPortBlockedMessage, true
	}
	if debuggerBlockedPorts[port] {
		return "debugger_port_blocked", DebuggerPortBlockedMessage, true
	}
	return "", "", false
}

func isHardBlockedPort(port int) bool {
	_, _, blocked := hardBlockedPortInfo(port)
	return blocked
}

func dangerousTargetInfo(port int, u *url.URL) (token, reason string, dangerous bool) {
	if u != nil && hasDebugPprofPath(u) {
		return dangerousPprofToken, dangerousPprofReason, true
	}
	if info, ok := dangerousLoopbackPorts[port]; ok {
		return info.token, info.reason, true
	}
	return "", "", false
}

func hasDebugPprofPath(u *url.URL) bool {
	if u == nil {
		return false
	}
	for _, candidate := range []string{u.Path, u.EscapedPath()} {
		if candidate == "" {
			continue
		}
		unescaped := candidate
		if dec, err := url.PathUnescape(candidate); err == nil {
			unescaped = dec
		}
		cleaned := path.Clean("/" + strings.ReplaceAll(strings.ToLower(unescaped), "\\", "/"))
		if cleaned == "/debug/pprof" || strings.HasPrefix(cleaned, "/debug/pprof/") || strings.Contains(cleaned, "/debug/pprof/") || strings.HasSuffix(cleaned, "/debug/pprof") {
			return true
		}
	}
	return false
}

var knownPortMeta = map[int]appSignature{
	631:   {label: "CUPS", suggestedName: "cups", lockdownTip: `Configure cupsd.conf to Listen localhost:631 instead of Port 631.`},
	2283:  {label: "Immich", suggestedName: "immich", lockdownTip: `In docker-compose.yml, change "2283:2283" to "127.0.0.1:2283:2283" and recreate the container.`},
	2368:  {label: "Ghost", suggestedName: "blog", lockdownTip: `Set server.host to "127.0.0.1" in config.production.json (or bind "127.0.0.1:2368:2368" in Docker).`},
	2375:  {label: "Docker TCP API (blocked)", suggestedName: "docker", lockdownTip: `Disable Docker's unencrypted TCP listener on port 2375.`},
	2376:  {label: "Docker TCP API TLS (blocked)", suggestedName: "docker", lockdownTip: `Do not expose Docker's daemon TCP listener on port 2376.`},
	2379:  {label: "etcd", suggestedName: "etcd", lockdownTip: `Bind etcd --listen-client-urls strictly to http://127.0.0.1:2379.`},
	3000:  {label: "Local web app", suggestedName: "app", lockdownTip: `Pass --host 127.0.0.1 (or HOST=127.0.0.1) when starting the app.`},
	3001:  {label: "Local web app", suggestedName: "app", lockdownTip: `Pass --host 127.0.0.1 (or bind "127.0.0.1:3001:3001" in Docker).`},
	4000:  {label: "Local web app", suggestedName: "app", lockdownTip: `Configure the app to bind 127.0.0.1 instead of 0.0.0.0.`},
	4173:  {label: "Vite preview", suggestedName: "preview", lockdownTip: `Run "vite preview --host 127.0.0.1" (omit --host 0.0.0.0).`},
	4321:  {label: "Astro dev server", suggestedName: "astro", lockdownTip: `Run "astro dev --host 127.0.0.1".`},
	5000:  {label: "Local web app", suggestedName: "app", lockdownTip: `Configure the server to listen on 127.0.0.1 instead of 0.0.0.0.`},
	5005:  {label: "Java JDWP debugger", suggestedName: "jdwp", lockdownTip: `Bind JDWP strictly to 127.0.0.1:5005 and disable it in production.`},
	5173:  {label: "Vite dev server", suggestedName: "dev", lockdownTip: `Run "vite --host 127.0.0.1" (the default without --host).`},
	6060:  {label: "Go debug/pprof", suggestedName: "pprof", lockdownTip: `Bind net/http/pprof strictly to 127.0.0.1:6060.`},
	6379:  {label: "Redis", suggestedName: "redis", lockdownTip: `Set "bind 127.0.0.1 ::1" and "protected-mode yes" in redis.conf.`},
	8000:  {label: "Local web server", suggestedName: "web", lockdownTip: `Bind to 127.0.0.1 (for example: python3 -m http.server --bind 127.0.0.1 8000).`},
	8080:  {label: "Local web server", suggestedName: "app", lockdownTip: `Configure the server to listen on 127.0.0.1 (or "127.0.0.1:8080:8080" in Docker).`},
	8081:  {label: "Local web server", suggestedName: "app", lockdownTip: `Configure the server to listen on 127.0.0.1 instead of 0.0.0.0.`},
	8088:  {label: "Local web server", suggestedName: "app", lockdownTip: `Configure the server to listen on 127.0.0.1 instead of 0.0.0.0.`},
	8096:  {label: "Jellyfin", suggestedName: "movies", lockdownTip: `In Jellyfin Dashboard -> Networking, set Local IP address to 127.0.0.1 (leave LAN open only if TVs/phones at home stream directly).`},
	8123:  {label: "Home Assistant", suggestedName: "homeassistant", lockdownTip: `Settings -> System -> Network -> HTTP server: set Server host to 127.0.0.1 and ::1 (for bridged Docker, bind "127.0.0.1:8123:8123" instead), then click Confirm within 5 minutes.`},
	8443:  {label: "Local HTTPS service", suggestedName: "app", lockdownTip: `Configure the service to bind to 127.0.0.1 instead of 0.0.0.0.`},
	8888:  {label: "Media / web server", suggestedName: "app", lockdownTip: `Bind the listener to 127.0.0.1:8888 (for MediaMTX: hlsAddress: 127.0.0.1:8888).`},
	9200:  {label: "Elasticsearch", suggestedName: "elastic", lockdownTip: `Set network.host: 127.0.0.1 in elasticsearch.yml.`},
	9222:  {label: "Chrome DevTools debugger (blocked)", suggestedName: "devtools", lockdownTip: `Keep Chrome remote debugging disabled or bound strictly to 127.0.0.1:9222.`},
	9229:  {label: "Node.js inspector (blocked)", suggestedName: "inspector", lockdownTip: `Keep Node.js --inspect bound strictly to 127.0.0.1:9229 and never expose it.`},
	11434: {label: "Ollama", suggestedName: "ollama", lockdownTip: `Set OLLAMA_HOST=127.0.0.1:11434 so Ollama is not reachable on your local Wi-Fi.`},
	27017: {label: "MongoDB", suggestedName: "mongo", lockdownTip: `Set net.bindIp: 127.0.0.1 in mongod.conf.`},
	32400: {label: "Plex Media Server", suggestedName: "plex", lockdownTip: `Plex expects local network discovery for TV clients; restrict LAN access with your host firewall if you only use Hogman.`},
}

var systemNoiseProcesses = map[string]bool{
	"controlce":        true,
	"controlcenter":    true,
	"adb":              true,
	"rapportd":         true,
	"airplayxp":        true,
	"mdnsrespo":        true,
	"mdnsresponder":    true,
	"sharingd":         true,
	"identitys":        true,
	"remoted":          true,
	"launchd":          true,
	"cupsd":            true,
	"avahi-dae":        true,
	"avahi-daemon":     true,
	"systemd-r":        true,
	"systemd-resolved": true,
	"sshd":             true,
	"screensha":        true,
	"ardagent":         true,
	// Non-HTTP infrastructure, VM, mesh, mail bridge, and database daemons.
	"limactl":       true,
	"colima":        true,
	"qemu-syst":     true,
	"gvproxy":       true,
	"vfkit":         true,
	"tailscaled":    true,
	"tailscale":     true,
	"postgres":      true,
	"postmaster":    true,
	"mysqld":        true,
	"mariadbd":      true,
	"mongod":        true,
	"redis-server":  true,
	"redis-ser":     true,
	"memcached":     true,
	"proton-bridge": true,
	"proton-br":     true,
}

var slugBadRE = regexp.MustCompile(`[^a-z0-9-]+`)

// ClassifyBindAddr classifies a raw listen host:port string into (host, port, exposure).
func ClassifyBindAddr(raw string) (host string, port int, exp Exposure, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, ExposureUnknown, false
	}
	// lsof may format as "*:8123", "127.0.0.1:8123", "[::1]:8123", "[fe80::1%en0]:8123",
	// or "localhost:8123". ss may format as "0.0.0.0:8123", "[::]:8123", "127.0.0.1%lo:8123".
	idx := strings.LastIndexByte(s, ':')
	if idx < 0 || idx == len(s)-1 {
		return "", 0, ExposureUnknown, false
	}
	h := s[:idx]
	pStr := s[idx+1:]
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, ExposureUnknown, false
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	// Strip IPv6 zone / interface suffix (%en0, %lo).
	if pct := strings.IndexByte(h, '%'); pct >= 0 {
		h = h[:pct]
	}
	switch strings.ToLower(h) {
	case "", "*", "0.0.0.0", "::":
		return h, p, ExposureLAN, true
	case "localhost", "127.0.0.1", "::1":
		return h, p, ExposureLoopback, true
	}
	if loopbackdns.IsLocalhostName(h) {
		return h, p, ExposureLoopback, true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return h, p, ExposureUnknown, true
	}
	if ip.IsLoopback() {
		return h, p, ExposureLoopback, true
	}
	return h, p, ExposureLAN, true
}

func hasCmdSegmentOrToken(lowCmd, target string) bool {
	if lowCmd == "" || target == "" {
		return false
	}
	for _, field := range strings.Fields(lowCmd) {
		trimmed := strings.Trim(field, `"'(),;`)
		if trimmed == "" {
			continue
		}
		parts := strings.FieldsFunc(trimmed, func(r rune) bool {
			return r == '/' || r == '\\'
		})
		for _, seg := range parts {
			if seg == target || strings.HasPrefix(seg, target+".") || strings.HasPrefix(seg, target+"-") {
				return true
			}
		}
	}
	return false
}

func matchAnySubstr(lowProc, lowCmd string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(lowProc, sub) || strings.Contains(lowCmd, sub) {
			return true
		}
	}
	return false
}

func defaultLoopbackTip(appName string, port int) string {
	return fmt.Sprintf(`Configure %s to listen on 127.0.0.1:%d instead of 0.0.0.0:%d (for Docker, map "127.0.0.1:%d:%d").`, appName, port, port, port, port)
}

func inferAppMeta(port int, proc, cmdline string) (appSignature, bool) {
	if isHardBlockedPort(port) {
		return knownPortMeta[port], false
	}
	if _, dangerous := dangerousLoopbackPorts[port]; dangerous {
		return knownPortMeta[port], false
	}
	lowProc := strings.ToLower(strings.TrimSpace(proc))
	lowCmd := strings.ToLower(strings.TrimSpace(cmdline))

	switch {
	case strings.Contains(lowCmd, "cam_proxy"):
		return appSignature{
			label:         "Live camera viewer",
			suggestedName: "cam",
			lockdownTip:   "Bind cam_proxy.py to 127.0.0.1 so only Hogman can reach it.",
		}, true
	case matchAnySubstr(lowProc, lowCmd, "go2rtc"):
		return appSignature{
			label:         "go2rtc (media gateway)",
			suggestedName: "go2rtc",
			lockdownTip:   `Bind api.listen to "127.0.0.1:1984" with username, password, and local_auth: true. Do not share raw go2rtc directly to a pen.`,
		}, true
	case strings.Contains(lowCmd, "/hass") || strings.Contains(lowCmd, "homeassistant/__main__"):
		return knownPortMeta[8123], true
	case matchAnySubstr(lowProc, lowCmd, "mediamtx"):
		return appSignature{
			label:         "MediaMTX",
			suggestedName: "cam",
			lockdownTip:   `Set api: no and hlsAddress: 127.0.0.1:8888 in mediamtx.yml.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "jellyseerr") || lowProc == "jellyseer":
		return appSignature{
			label:         "Jellyseerr",
			suggestedName: "jellyseerr",
			lockdownTip:   defaultLoopbackTip("Jellyseerr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "jellyfin"):
		return knownPortMeta[8096], true
	case matchAnySubstr(lowProc, lowCmd, "ollama"):
		return knownPortMeta[11434], true
	case matchAnySubstr(lowProc, lowCmd, "qbittorrent") || lowProc == "qbittorre":
		return appSignature{
			label:         "qBittorrent",
			suggestedName: "qbittorrent",
			lockdownTip:   fmt.Sprintf(`In qBittorrent Settings -> Web UI, set IP address to 127.0.0.1 (port %d).`, port),
		}, true
	case lowProc == "plex" || strings.HasPrefix(lowProc, "plexmedia") || strings.HasPrefix(lowProc, `plex\x20`) ||
		strings.Contains(lowCmd, "plexmediaserver") || strings.Contains(lowCmd, "plex media server"):
		return knownPortMeta[32400], true
	case matchAnySubstr(lowProc, lowCmd, "transmission") || lowProc == "transmiss":
		return appSignature{
			label:         "Transmission",
			suggestedName: "transmission",
			lockdownTip:   `Set "rpc-bind-address": "127.0.0.1" in Transmission's settings.json.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "syncthing"):
		if port == 22000 {
			return appSignature{
				label:         "Syncthing (sync)",
				suggestedName: "syncthing",
				lockdownTip:   fmt.Sprintf(`Syncthing sync traffic on port %d is not a web UI; share Syncthing's web GUI port (default 8384) instead.`, port),
			}, false
		}
		return appSignature{
			label:         "Syncthing",
			suggestedName: "syncthing",
			lockdownTip:   fmt.Sprintf(`In Syncthing Settings -> GUI, set GUI Listen Address to 127.0.0.1:%d.`, port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "sonarr"):
		return appSignature{
			label:         "Sonarr",
			suggestedName: "sonarr",
			lockdownTip:   defaultLoopbackTip("Sonarr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "radarr"):
		return appSignature{
			label:         "Radarr",
			suggestedName: "radarr",
			lockdownTip:   defaultLoopbackTip("Radarr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "lidarr"):
		return appSignature{
			label:         "Lidarr",
			suggestedName: "lidarr",
			lockdownTip:   defaultLoopbackTip("Lidarr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "bazarr"):
		return appSignature{
			label:         "Bazarr",
			suggestedName: "bazarr",
			lockdownTip:   defaultLoopbackTip("Bazarr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "prowlarr"):
		return appSignature{
			label:         "Prowlarr",
			suggestedName: "prowlarr",
			lockdownTip:   defaultLoopbackTip("Prowlarr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "readarr"):
		return appSignature{
			label:         "Readarr",
			suggestedName: "readarr",
			lockdownTip:   defaultLoopbackTip("Readarr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "overseerr"):
		return appSignature{
			label:         "Overseerr",
			suggestedName: "overseerr",
			lockdownTip:   defaultLoopbackTip("Overseerr", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "tautulli"):
		return appSignature{
			label:         "Tautulli",
			suggestedName: "tautulli",
			lockdownTip:   defaultLoopbackTip("Tautulli", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "navidrome"):
		return appSignature{
			label:         "Navidrome",
			suggestedName: "navidrome",
			lockdownTip:   defaultLoopbackTip("Navidrome", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "audiobookshelf") || lowProc == "audiobook":
		return appSignature{
			label:         "Audiobookshelf",
			suggestedName: "audiobookshelf",
			lockdownTip:   defaultLoopbackTip("Audiobookshelf", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "calibre-web", "calibreweb") || hasCmdSegmentOrToken(lowCmd, "cps.py"):
		return appSignature{
			label:         "Calibre-Web",
			suggestedName: "calibre",
			lockdownTip:   defaultLoopbackTip("Calibre-Web", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "paperless"):
		return appSignature{
			label:         "Paperless-ngx",
			suggestedName: "paperless",
			lockdownTip:   defaultLoopbackTip("Paperless-ngx", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "portainer"):
		return appSignature{
			label:         "Portainer",
			suggestedName: "portainer",
			lockdownTip:   defaultLoopbackTip("Portainer", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "grafana") || lowProc == "grafana-s":
		return appSignature{
			label:         "Grafana",
			suggestedName: "grafana",
			lockdownTip:   `Set http_addr = 127.0.0.1 in grafana.ini.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "prometheus") || lowProc == "prometheu":
		return appSignature{
			label:         "Prometheus",
			suggestedName: "prometheus",
			lockdownTip:   fmt.Sprintf(`Start Prometheus with --web.listen-address=127.0.0.1:%d.`, port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "uptime-kuma", "uptime_kuma", "uptimekuma") || lowProc == "uptime-ku":
		return appSignature{
			label:         "Uptime Kuma",
			suggestedName: "uptime-kuma",
			lockdownTip:   defaultLoopbackTip("Uptime Kuma", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "gitea"):
		return appSignature{
			label:         "Gitea",
			suggestedName: "gitea",
			lockdownTip:   `Set HTTP_ADDR = 127.0.0.1 in Gitea's app.ini.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "forgejo"):
		return appSignature{
			label:         "Forgejo",
			suggestedName: "forgejo",
			lockdownTip:   `Set HTTP_ADDR = 127.0.0.1 in Forgejo's app.ini.`,
		}, true
	case lowProc == "ghost" || hasCmdSegmentOrToken(lowCmd, "ghost"):
		return knownPortMeta[2368], true
	case matchAnySubstr(lowProc, lowCmd, "open-webui", "open_webui", "openwebui"):
		return appSignature{
			label:         "Open WebUI",
			suggestedName: "open-webui",
			lockdownTip:   defaultLoopbackTip("Open WebUI", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "pihole", "pi-hole"):
		return appSignature{
			label:         "Pi-hole",
			suggestedName: "pihole",
			lockdownTip:   defaultLoopbackTip("Pi-hole", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "adguardhome", "adguard-home") || lowProc == "adguardho":
		return appSignature{
			label:         "AdGuard Home",
			suggestedName: "adguard",
			lockdownTip:   defaultLoopbackTip("AdGuard Home", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "vaultwarden") || lowProc == "vaultward":
		return appSignature{
			label:         "Vaultwarden",
			suggestedName: "vaultwarden",
			lockdownTip:   `Set ROCKET_ADDRESS=127.0.0.1 in Vaultwarden's configuration.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "nextcloud"):
		return appSignature{
			label:         "Nextcloud",
			suggestedName: "nextcloud",
			lockdownTip:   defaultLoopbackTip("Nextcloud", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "mealie"):
		return appSignature{
			label:         "Mealie",
			suggestedName: "mealie",
			lockdownTip:   defaultLoopbackTip("Mealie", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "freshrss"):
		return appSignature{
			label:         "FreshRSS",
			suggestedName: "freshrss",
			lockdownTip:   defaultLoopbackTip("FreshRSS", port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "miniflux"):
		return appSignature{
			label:         "Miniflux",
			suggestedName: "miniflux",
			lockdownTip:   fmt.Sprintf(`Set LISTEN_ADDR=127.0.0.1:%d for Miniflux.`, port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "photoprism") || lowProc == "photopris":
		return appSignature{
			label:         "PhotoPrism",
			suggestedName: "photoprism",
			lockdownTip:   `Set PHOTOPRISM_HTTP_HOST=127.0.0.1.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "stirling-pdf", "stirling_pdf", "stirlingpdf") || lowProc == "stirling-":
		return appSignature{
			label:         "Stirling-PDF",
			suggestedName: "stirling-pdf",
			lockdownTip:   defaultLoopbackTip("Stirling-PDF", port),
		}, true
	case lowProc == "n8n" || hasCmdSegmentOrToken(lowCmd, "n8n"):
		return appSignature{
			label:         "n8n",
			suggestedName: "n8n",
			lockdownTip:   `Set N8N_LISTEN_ADDRESS=127.0.0.1.`,
		}, true
	case matchAnySubstr(lowProc, lowCmd, "filebrowser", "file-browser") || lowProc == "filebrows":
		return appSignature{
			label:         "File Browser",
			suggestedName: "files",
			lockdownTip:   fmt.Sprintf(`Run filebrowser with --address 127.0.0.1 --port %d.`, port),
		}, true
	case matchAnySubstr(lowProc, lowCmd, "code-server") || lowProc == "code-serv":
		return appSignature{
			label:         "code-server",
			suggestedName: "code",
			lockdownTip:   fmt.Sprintf(`Set bind-addr: 127.0.0.1:%d in code-server's config.yaml.`, port),
		}, true
	case lowProc == "vite" || hasCmdSegmentOrToken(lowCmd, "vite"):
		return knownPortMeta[5173], true
	case strings.Contains(lowCmd, "next-server") || strings.Contains(lowCmd, "next dev") || strings.Contains(lowCmd, "next start"):
		return appSignature{
			label:         "Next.js",
			suggestedName: "app",
			lockdownTip:   `Pass "-H 127.0.0.1" (next dev -H 127.0.0.1).`,
		}, true
	case strings.Contains(lowProc, "caddy"):
		return appSignature{
			label:         "Caddy web server",
			suggestedName: "web",
			lockdownTip:   `Bind Caddy sites to 127.0.0.1:<port> when serving behind Hogman.`,
		}, true
	case strings.Contains(lowProc, "nginx"):
		return appSignature{
			label:         "nginx",
			suggestedName: "web",
			lockdownTip:   `Use "listen 127.0.0.1:<port>;" in your nginx server block.`,
		}, true
	}

	if sig, ok := knownPortMeta[port]; ok {
		return sig, false
	}

	label := cleanProcessLabel(proc, cmdline)
	if label == "" {
		label = fmt.Sprintf("Local server (:%d)", port)
	}
	return appSignature{
		label:         label,
		suggestedName: sanitizeSuggestedName(label, port),
		lockdownTip:   fmt.Sprintf(`Configure this app to listen on 127.0.0.1:%d instead of 0.0.0.0:%d (for Docker, map "127.0.0.1:%d:%d").`, port, port, port, port),
	}, false
}

func sanitizeProcessName(proc string) string {
	p := strings.TrimSpace(proc)
	if p == "" {
		return ""
	}
	// Strip any control characters or path components; never include '=' or whitespace.
	p = filepath.Base(p)
	if p == "." || p == "/" || strings.ContainsAny(p, "= \t\r\n") {
		return ""
	}
	return p
}

var recognizedScriptExts = map[string]bool{
	".js":  true,
	".mjs": true,
	".cjs": true,
	".ts":  true,
	".mts": true,
	".cts": true,
	".py":  true,
	".rb":  true,
	".jar": true,
	".war": true,
	".php": true,
	".pl":  true,
	".sh":  true,
}

// cleanProcessLabel derives a safe display label from proc and cmdline without
// ever leaking inline code, environment assignments, or secret argv tokens.
// When encountering inline-code flags (-c, -e, -m, -p, --eval, --command,
// --print, including bundled short flags like -uc/-we), scanning stops
// immediately and falls back to the process basename only. Space-separated
// values of known value-taking flags are skipped, and positional labels are
// extracted ONLY from recognized script/jar extensions.
func cleanProcessLabel(proc, cmdline string) string {
	p := sanitizeProcessName(proc)
	if p == "" {
		return ""
	}
	low := strings.ToLower(p)
	isInterpreter := strings.HasPrefix(low, "python") ||
		low == "node" ||
		low == "ruby" ||
		low == "java" ||
		low == "php" ||
		low == "perl" ||
		low == "deno" ||
		low == "bun" ||
		low == "sh" ||
		low == "bash" ||
		low == "zsh"
	if !isInterpreter || strings.TrimSpace(cmdline) == "" {
		return p
	}

	fields := strings.Fields(cmdline)
	for i := 1; i < len(fields); i++ {
		arg := fields[i]
		lowArg := strings.ToLower(arg)

		// Stop immediately on inline-code / print / module flags so following
		// code or secrets are never inspected or returned as a display label.
		if isInlineCodeFlag(low, lowArg) || arg == "--" {
			return p
		}
		if takesSeparateFlagValue(arg, lowArg) {
			i++ // skip the flag's following space-separated value
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		// Reject any positional arg containing '=', whitespace, or shell/code metacharacters.
		if strings.ContainsAny(arg, "= \t\r\n\"'`;$|&<>()") {
			return p
		}
		ext := strings.ToLower(filepath.Ext(arg))
		if !recognizedScriptExts[ext] {
			return p
		}
		base := filepath.Base(arg)
		base = strings.TrimSuffix(base, filepath.Ext(base))
		if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "= \t\r\n") {
			return p
		}
		return base
	}
	return p
}

func takesSeparateFlagValue(arg, lowArg string) bool {
	switch arg {
	case "-W", "-X", "-I", "-f":
		return true
	}
	switch lowArg {
	case "--env-file", "-r", "--require", "--import", "--loader", "--config", "-cp", "-classpath":
		return true
	}
	return false
}

func isInlineCodeFlag(lowProc, lowArg string) bool {
	switch lowArg {
	case "-c", "-e", "-m", "-p", "--eval", "--command", "--print":
		return true
	}
	if strings.HasPrefix(lowArg, "--eval=") ||
		strings.HasPrefix(lowArg, "--command=") ||
		strings.HasPrefix(lowArg, "--print=") {
		return true
	}
	// Java single-dash multi-letter flags (-cp, -classpath, -D..., -X..., -jar)
	// are not POSIX bundled short flags.
	if lowProc == "java" || lowArg == "-cp" || lowArg == "-classpath" {
		return false
	}
	// Scan every character in single-dash short/combined flags (e.g. -uc, -we, -pe,
	// -c"API_KEY=...") for inline-code / module / print flag letters (c, e, m, p).
	if strings.HasPrefix(lowArg, "-") && !strings.HasPrefix(lowArg, "--") && len(lowArg) > 1 {
		for i := 1; i < len(lowArg); i++ {
			switch lowArg[i] {
			case 'c', 'e', 'm', 'p':
				return true
			}
		}
	}
	return false
}

func sanitizeSuggestedName(label string, port int) string {
	s := strings.ToLower(strings.TrimSpace(label))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	s = slugBadRE.ReplaceAllString(s, "")
	s = strings.Trim(s, "-")
	// D-56: never silently truncate long labels; fall back cleanly to app-<port>.
	if len(s) > 24 || s == "" || !share.NameRE.MatchString(s) || share.IsReservedName(s) || s == "list" || s == "stop" {
		return fmt.Sprintf("app-%d", port)
	}
	return s
}

func isSystemNoise(port int, proc, cmdline string, hasShare bool) bool {
	if hasShare || isHardBlockedPort(port) {
		return false
	}
	lowProc := strings.ToLower(strings.TrimSpace(proc))
	lowCmd := strings.ToLower(strings.TrimSpace(cmdline))
	if systemNoiseProcesses[lowProc] {
		return true
	}
	if strings.HasPrefix(lowProc, "qemu-system-") || strings.Contains(lowCmd, "qemu-system-") {
		return true
	}
	// Proton Mail Bridge / local SMTP & IMAP bridge ports.
	if port == 1025 || port == 1143 {
		return true
	}
	if lowProc == "bridge" && strings.Contains(lowCmd, "proton") {
		return true
	}
	// Syncthing sync protocol listener (non-HTTP).
	if port == 22000 && (lowProc == "" || strings.Contains(lowProc, "syncthing") || strings.Contains(lowCmd, "syncthing")) {
		return true
	}
	if _, known := knownPortMeta[port]; known {
		return false
	}
	if port < 1024 || port >= 49152 {
		return true
	}
	return false
}

// targetPort extracts the real local TCP port when target points at any
// loopback address (127.0.0.0/8, ::1, IPv4-mapped ::ffff:127.0.0.0/8) or
// localhost / *.localhost name. Returns 0 for folders, unix://, or non-loopback targets.
func targetPort(target string) int {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(strings.ToLower(trimmed), "unix://") {
		return 0
	}
	if n, err := strconv.Atoi(trimmed); err == nil && n > 0 && n <= 65535 {
		return n
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return 0
	}
	if !isLoopbackHostname(u.Hostname()) {
		return 0
	}
	if pStr := u.Port(); pStr != "" {
		n, err := strconv.Atoi(pStr)
		if err != nil || n < 1 || n > 65535 {
			return 0
		}
		return n
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return 443
	case "http":
		return 80
	default:
		return 0
	}
}

func isLoopbackHostname(rawHost string) bool {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	if host == "" {
		return false
	}
	if loopbackdns.IsLocalhostName(host) {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && share.IsLoopbackIP(ip)
}

// ActiveShareRef describes an active share from hostd for cross-referencing with discovered local ports.
type ActiveShareRef struct {
	Name   string
	Zone   string
	FQDN   string
	Target string
	Folder bool
}

// AggregateListeners groups raw OS listening sockets by port, filters out
// Hogman's own processes/ports, attaches exposure badges, Docker blocks,
// dangerous-port metadata, and active share links.
func AggregateListeners(raw []RawListener, excludePorts map[int]bool, shares []ActiveShareRef, includeAll bool) []LocalServer {
	shareByPort := make(map[int][]ShareRef)
	for _, sh := range shares {
		if sh.Folder {
			continue
		}
		if p := targetPort(sh.Target); p > 0 {
			fqdn := sh.FQDN
			if fqdn == "" && sh.Name != "" && sh.Zone != "" {
				fqdn = sh.Name + "." + sh.Zone
			}
			shareByPort[p] = append(shareByPort[p], ShareRef{
				Name: sh.Name,
				Pen:  link.ShortPenLabel(sh.Zone),
				Zone: sh.Zone,
				FQDN: fqdn,
				URL:  "https://" + fqdn,
			})
		}
	}

	type acc struct {
		port        int
		pid         int
		proc        string
		cmd         string
		addrs       map[string]bool
		hasIPv4     bool
		hasIPv6     bool
		hasLAN      bool
		hasLoop     bool
		unknownBind bool
	}
	byPort := make(map[int]*acc)

	for _, r := range raw {
		cleanProc := sanitizeProcessName(r.Process)
		lowProc := strings.ToLower(cleanProc)
		if lowProc == "hogman" || strings.HasPrefix(lowProc, "hogman-") {
			continue
		}
		var (
			host string
			port int
			exp  Exposure
			ok   bool
		)
		if r.UnknownBind {
			port = r.Port
			if port <= 0 && r.Addr != "" {
				_, p, _, pok := ClassifyBindAddr(r.Addr)
				if pok {
					port = p
				}
			}
			ok = port > 0 && port <= 65535
			exp = ExposureUnknown
		} else {
			host, port, exp, ok = ClassifyBindAddr(r.Addr)
		}
		if !ok || excludePorts[port] {
			continue
		}
		a, exists := byPort[port]
		if !exists {
			a = &acc{port: port, pid: r.PID, proc: cleanProc, cmd: r.Command, addrs: make(map[string]bool)}
			byPort[port] = a
		}
		if a.cmd == "" && r.Command != "" {
			a.cmd = r.Command
		}
		if a.proc == "" && cleanProc != "" {
			a.proc = cleanProc
		}
		if r.UnknownBind {
			a.unknownBind = true
			if r.IPv6Only {
				a.hasIPv6 = true
			} else {
				a.hasIPv4 = true
			}
			continue
		}
		a.addrs[r.Addr] = true
		if exp == ExposureLAN {
			a.hasLAN = true
		} else if exp == ExposureLoopback {
			a.hasLoop = true
		}
		if host == "::1" || host == "::" || strings.Contains(host, ":") {
			a.hasIPv6 = true
		} else {
			a.hasIPv4 = true
		}
	}

	out := make([]LocalServer, 0, len(byPort))
	for _, a := range byPort {
		refs := shareByPort[a.port]
		noise := isSystemNoise(a.port, a.proc, a.cmd, len(refs) > 0)
		if noise && !includeAll {
			continue
		}
		addrs := make([]string, 0, len(a.addrs))
		for addr := range a.addrs {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)

		exp := ExposureUnknown
		if a.hasLAN {
			exp = ExposureLAN
		} else if a.hasLoop && !a.unknownBind {
			exp = ExposureLoopback
		}

		target := strconv.Itoa(a.port)
		if a.hasIPv6 && !a.hasIPv4 && (exp == ExposureLoopback || exp == ExposureUnknown) {
			target = fmt.Sprintf("http://[::1]:%d", a.port)
		}

		sig, matchedSig := inferAppMeta(a.port, a.proc, a.cmd)
		tip := ""
		if exp == ExposureLAN || exp == ExposureUnknown {
			tip = sig.lockdownTip
		}

		_, blockedReason, blocked := hardBlockedPortInfo(a.port)
		dangerToken, dangerReason, _ := dangerousTargetInfo(a.port, nil)
		_, knownPort := knownPortMeta[a.port]
		knownWebPort := knownPort && !blocked && dangerToken == ""
		var gameLabel string
		if a.port >= portshare.MinSharePort && a.port <= portshare.MaxSharePort {
			gameLabel, _ = portshare.CuratedGamePortLabel(uint16(a.port))
		}
		knownApp := !noise && !blocked && dangerToken == "" && (len(refs) > 0 || matchedSig || knownWebPort || gameLabel != "")

		out = append(out, LocalServer{
			Port:            a.port,
			Proto:           portshare.ProtoTCP,
			GameLabel:       gameLabel,
			Target:          target,
			BindAddrs:       addrs,
			Exposure:        exp,
			PID:             a.pid,
			Process:         a.proc,
			Label:           sig.label,
			SuggestedName:   sig.suggestedName,
			LockdownTip:     tip,
			KnownApp:        knownApp,
			SystemNoise:     noise,
			Blocked:         blocked,
			BlockedReason:   blockedReason,
			DangerousToken:  dangerToken,
			DangerousReason: dangerReason,
			SharedAs:        refs,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		iShared := len(out[i].SharedAs) > 0
		jShared := len(out[j].SharedAs) > 0
		if iShared != jShared {
			return iShared
		}
		if out[i].KnownApp != out[j].KnownApp {
			return out[i].KnownApp
		}
		if out[i].SystemNoise != out[j].SystemNoise {
			return !out[i].SystemNoise
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// AggregateUDPListeners groups raw unconnected UDP listening sockets by port,
// strictly enforcing:
//   - unconnected endpoints only (remote == 0.0.0.0:0 / *:* / [::]:0)
//   - ports strictly in 1024..49151
//   - excluding Hogman's own processes and dynamic excludePorts
//   - applying systemNoiseProcesses and cleanProcessLabel
//   - tagging every entry with proto="udp" and game_label populated strictly
//     from portshare.CuratedGamePortLabel.
func AggregateUDPListeners(raw []RawListener, excludePorts map[int]bool, includeAll bool) []LocalServer {
	type acc struct {
		port    int
		pid     int
		proc    string
		cmd     string
		addrs   map[string]bool
		hasLAN  bool
		hasLoop bool
	}
	byPort := make(map[int]*acc)

	for _, r := range raw {
		if r.PeerAddr != "" && !isUnconnectedUDPPeer(r.PeerAddr) {
			continue
		}
		cleanProc := sanitizeProcessName(r.Process)
		lowProc := strings.ToLower(cleanProc)
		if lowProc == "hogman" || strings.HasPrefix(lowProc, "hogman-") {
			continue
		}
		_, port, exp, ok := ClassifyBindAddr(r.Addr)
		if !ok || port < MinUDPScanPort || port > MaxUDPScanPort || excludePorts[port] {
			continue
		}
		a, exists := byPort[port]
		if !exists {
			a = &acc{port: port, pid: r.PID, proc: cleanProc, cmd: r.Command, addrs: make(map[string]bool)}
			byPort[port] = a
		}
		if a.cmd == "" && r.Command != "" {
			a.cmd = r.Command
		}
		if a.proc == "" && cleanProc != "" {
			a.proc = cleanProc
		}
		a.addrs[r.Addr] = true
		if exp == ExposureLAN {
			a.hasLAN = true
		} else if exp == ExposureLoopback {
			a.hasLoop = true
		}
	}

	out := make([]LocalServer, 0, len(byPort))
	for _, a := range byPort {
		noise := isSystemNoise(a.port, a.proc, a.cmd, false)
		if noise && !includeAll {
			continue
		}
		addrs := make([]string, 0, len(a.addrs))
		for addr := range a.addrs {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)

		exp := ExposureUnknown
		if a.hasLAN {
			exp = ExposureLAN
		} else if a.hasLoop {
			exp = ExposureLoopback
		}

		gameLabel, isCuratedGame := portshare.CuratedGamePortLabel(uint16(a.port))
		label := cleanProcessLabel(a.proc, a.cmd)
		if label == "" {
			if isCuratedGame {
				label = gameLabel
			} else {
				label = fmt.Sprintf("UDP service (:%d)", a.port)
			}
		}
		suggestedSource := label
		if isCuratedGame {
			suggestedSource = gameLabel
		}

		blocked := portshare.IsHardBlockedPort(uint16(a.port))
		blockedReason := ""
		if blocked {
			blockedReason = fmt.Sprintf("port %d is blocked by security policy", a.port)
		}
		dangerToken := ""
		dangerReason := ""
		if !blocked {
			if confLabel, ok := portshare.RequiresPortConfirmation(uint16(a.port)); ok {
				dangerToken = strconv.Itoa(a.port)
				dangerReason = fmt.Sprintf("%s (port %d) requires explicit confirmation before sharing.", confLabel, a.port)
			}
		}

		out = append(out, LocalServer{
			Port:            a.port,
			Proto:           portshare.ProtoUDP,
			GameLabel:       gameLabel,
			Target:          fmt.Sprintf("udp:%d", a.port),
			BindAddrs:       addrs,
			Exposure:        exp,
			PID:             a.pid,
			Process:         a.proc,
			Label:           label,
			SuggestedName:   sanitizeSuggestedName(suggestedSource, a.port),
			KnownApp:        !noise && !blocked && dangerToken == "" && isCuratedGame,
			SystemNoise:     noise,
			Blocked:         blocked,
			BlockedReason:   blockedReason,
			DangerousToken:  dangerToken,
			DangerousReason: dangerReason,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].KnownApp != out[j].KnownApp {
			return out[i].KnownApp
		}
		if out[i].SystemNoise != out[j].SystemNoise {
			return !out[i].SystemNoise
		}
		return out[i].Port < out[j].Port
	})
	return out
}
