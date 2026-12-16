package portshare

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	// ErrInvalidTarget indicates malformed <proto>:<port[-end]> syntax.
	ErrInvalidTarget = errors.New("portshare: invalid target specification")

	// ErrInvalidName indicates a malformed or reserved port share label.
	ErrInvalidName = errors.New("portshare: invalid port share name")

	// ErrInvalidProto indicates an unsupported protocol string.
	ErrInvalidProto = errors.New("portshare: invalid protocol")

	// ErrPortRange indicates a port or port range outside 1024..65535 or 1..4 contiguous ports.
	ErrPortRange = errors.New("portshare: invalid port range")

	// ErrPortBlocked indicates a port is on the hard-blocked security denylist.
	ErrPortBlocked = errors.New("portshare: port is blocked by security policy")

	// ErrPortConfirmationRequired indicates a sensitive port requires explicit confirmation.
	ErrPortConfirmationRequired = errors.New("portshare: port requires explicit confirmation")

	// ErrPortInternal indicates a port conflicts with a locally bound Hogman internal port.
	ErrPortInternal = errors.New("portshare: port conflicts with an internal Hogman listener")

	shareNameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	reservedNSRE = regexp.MustCompile(`^ns[0-9]*$`)

	reservedShareNames = map[string]bool{
		"home":            true,
		"ns":              true,
		"control":         true,
		"derp":            true,
		"api":             true,
		"gate":            true,
		"www":             true,
		"my":              true,
		"nodes":           true,
		"registrar":       true,
		"search":          true,
		"join":            true,
		"admin":           true,
		"_acme-challenge": true,
	}

	hardBlockedPorts = map[uint16]bool{
		2375:  true, // Docker daemon (plaintext)
		2376:  true, // Docker daemon (TLS)
		2379:  true, // etcd client
		2380:  true, // etcd peer
		3306:  true, // MySQL
		3389:  true, // RDP
		5005:  true, // Java JDWP debugger
		5037:  true, // Android ADB
		5432:  true, // PostgreSQL
		5900:  true, // VNC
		5901:  true,
		5902:  true,
		5903:  true,
		5904:  true,
		5905:  true,
		5906:  true,
		5907:  true,
		5908:  true,
		5909:  true,
		6060:  true, // Go pprof
		6379:  true, // Redis
		6443:  true, // Kubernetes API
		9200:  true, // Elasticsearch HTTP
		9222:  true, // Chrome DevTools
		9229:  true, // Node.js inspector
		9300:  true, // Elasticsearch transport
		10250: true, // Kubernetes kubelet
		11211: true, // Memcached
		27017: true, // MongoDB
		41641: true, // WireGuard / Tailscale default
		41642: true, // Hogman internal
		41645: true, // Hogman Pen Lock revlog gossip
		41646: true, // Hogman port-share mux
	}

	confirmationPorts = map[uint16]string{
		11434: "Ollama",
		25575: "Minecraft RCON",
		1080:  "SOCKS proxy",
		3128:  "HTTP proxy",
		8118:  "Privoxy",
	}

	curatedGamePorts = map[uint16]string{
		25565: "Minecraft Java",
		19132: "Minecraft Bedrock",
		2456:  "Valheim",
		34197: "Factorio",
		7777:  "Terraria",
		8211:  "Palworld",
		42420: "Vintage Story",
		16261: "Project Zomboid",
	}
)

// TargetSpec is a parsed protocol + contiguous port list specification.
type TargetSpec struct {
	Proto string
	Ports []uint16
}

// String formats t back to canonical "<proto>:<port[-end]>" syntax.
func (t TargetSpec) String() string {
	return FormatTargetSpec(t.Proto, t.Ports)
}

// ValidateProto enforces canonical lowercase protocol values ("tcp", "udp", or "tcp+udp").
func ValidateProto(proto string) error {
	switch proto {
	case ProtoTCP, ProtoUDP, ProtoTCPUDP:
		return nil
	default:
		return fmt.Errorf("%w: %q (want tcp, udp, or tcp+udp)", ErrInvalidProto, proto)
	}
}

// IsReservedName reports whether label is reserved by the network, prefixed
// with "admin-", or uses punycode ("xn--").
func IsReservedName(label string) bool {
	if reservedShareNames[label] || reservedNSRE.MatchString(label) {
		return true
	}
	return strings.HasPrefix(label, "xn--") || strings.HasPrefix(label, "admin-")
}

// ValidateName enforces a single lowercase port-share label (1..32 chars,
// [a-z0-9-], no leading/trailing hyphen, no dots, not reserved, no punycode xn--).
func ValidateName(name string) error {
	if len(name) == 0 || len(name) > 32 {
		return fmt.Errorf("%w: length must be 1..32 characters", ErrInvalidName)
	}
	if strings.Contains(name, ".") {
		return fmt.Errorf("%w: %q must be a single label without dots", ErrInvalidName, name)
	}
	if !shareNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q must match lowercase [a-z0-9-] without leading/trailing hyphens", ErrInvalidName, name)
	}
	if IsReservedName(name) {
		return fmt.Errorf("%w: %q is reserved", ErrInvalidName, name)
	}
	return nil
}

// IsHardBlockedPort reports whether port is unconditionally forbidden as a
// port-share target across control and hostd.
func IsHardBlockedPort(port uint16) bool {
	return hardBlockedPorts[port]
}

// RequiresPortConfirmation reports whether port requires explicit typed
// confirmation (HTTP 409 / --confirm-port) and returns its human-readable label.
func RequiresPortConfirmation(port uint16) (label string, ok bool) {
	label, ok = confirmationPorts[port]
	return label, ok
}

// CuratedGamePortLabel returns the curated game name for well-known game server ports.
func CuratedGamePortLabel(port uint16) (string, bool) {
	label, ok := curatedGamePorts[port]
	return label, ok
}

func parseStrictPort(raw string) (uint16, error) {
	if len(raw) == 0 || len(raw) > 5 || raw[0] == '0' {
		return 0, fmt.Errorf("%w: invalid port %q", ErrPortRange, raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%w: invalid port %q", ErrPortRange, raw)
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < MinSharePort || n > MaxSharePort {
		return 0, fmt.Errorf("%w: port %q must be in %d..%d", ErrPortRange, raw, MinSharePort, MaxSharePort)
	}
	return uint16(n), nil
}

// ParseTargetSpec parses "<proto>:<port>" or "<proto>:<start>-<end>" (e.g.,
// "tcp:25565", "udp:2456-2457", "tcp+udp:19132") enforcing 1..4 contiguous
// ports in 1024..65535. Call ValidatePortList to enforce policy denylists,
// confirmation prompts, and dynamic internal Hogman port exclusions.
func ParseTargetSpec(raw string) (TargetSpec, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	proto, portPart, ok := strings.Cut(trimmed, ":")
	if !ok || proto == "" || portPart == "" || strings.Contains(portPart, ":") {
		return TargetSpec{}, fmt.Errorf("%w: expected <tcp|udp|tcp+udp>:<port[-end]>", ErrInvalidTarget)
	}
	if err := ValidateProto(proto); err != nil {
		return TargetSpec{}, err
	}
	var ports []uint16
	if startStr, endStr, isRange := strings.Cut(portPart, "-"); isRange {
		if strings.Contains(endStr, "-") {
			return TargetSpec{}, fmt.Errorf("%w: invalid port range %q", ErrPortRange, portPart)
		}
		start, err := parseStrictPort(startStr)
		if err != nil {
			return TargetSpec{}, err
		}
		end, err := parseStrictPort(endStr)
		if err != nil {
			return TargetSpec{}, err
		}
		if end < start {
			return TargetSpec{}, fmt.Errorf("%w: end port %d < start port %d", ErrPortRange, end, start)
		}
		count := int(end) - int(start) + 1
		if count > MaxPortsPerShare {
			return TargetSpec{}, fmt.Errorf("%w: port range spans %d ports (max %d)", ErrPortRange, count, MaxPortsPerShare)
		}
		ports = make([]uint16, count)
		for i := range count {
			ports[i] = start + uint16(i)
		}
	} else {
		p, err := parseStrictPort(portPart)
		if err != nil {
			return TargetSpec{}, err
		}
		ports = []uint16{p}
	}
	return TargetSpec{Proto: proto, Ports: ports}, nil
}

// FormatTargetSpec formats a canonical protocol and port list into
// "<proto>:<port>" or "<proto>:<start>-<end>".
func FormatTargetSpec(proto string, ports []uint16) string {
	if proto == "" || len(ports) == 0 {
		return ""
	}
	if len(ports) == 1 {
		return fmt.Sprintf("%s:%d", proto, ports[0])
	}
	contiguous := true
	for i := 1; i < len(ports); i++ {
		if ports[i] != ports[i-1]+1 {
			contiguous = false
			break
		}
	}
	if contiguous {
		return fmt.Sprintf("%s:%d-%d", proto, ports[0], ports[len(ports)-1])
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(int(p))
	}
	return proto + ":" + strings.Join(parts, ",")
}

// ValidatePortList validates a canonical sorted contiguous 1..4 port list in
// 1024..65535 against the hard-blocked denylist, dynamic internal Hogman ports,
// and confirmation-required ports (unless confirmPort is true).
func ValidatePortList(ports []uint16, confirmPort bool, internalPorts map[uint16]bool) error {
	if len(ports) == 0 || len(ports) > MaxPortsPerShare {
		return fmt.Errorf("%w: expected 1..%d ports, got %d", ErrPortRange, MaxPortsPerShare, len(ports))
	}
	for i, p := range ports {
		if p < MinSharePort {
			return fmt.Errorf("%w: port %d must be in %d..%d", ErrPortRange, p, MinSharePort, MaxSharePort)
		}
		if i > 0 {
			if p <= ports[i-1] {
				return fmt.Errorf("%w: ports must be strictly ascending and unique", ErrPortRange)
			}
			if p != ports[i-1]+1 {
				return fmt.Errorf("%w: ports must form a contiguous range", ErrPortRange)
			}
		}
		if IsHardBlockedPort(p) {
			return fmt.Errorf("%w: port %d is not allowed", ErrPortBlocked, p)
		}
		if internalPorts[p] {
			return fmt.Errorf("%w: port %d is in use by Hogman", ErrPortInternal, p)
		}
		if !confirmPort {
			if label, ok := RequiresPortConfirmation(p); ok {
				return fmt.Errorf("%w: port %d (%s) requires explicit confirmation", ErrPortConfirmationRequired, p, label)
			}
		}
	}
	return nil
}
