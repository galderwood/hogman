package agent

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// DiagReport is the authenticated diagnostic snapshot served by the local pen
// agent at GET /diag (with optional ?probe=1 for a live mesh ping to the pen's
// core infrastructure peer).
type DiagReport struct {
	Zone         string          `json:"zone"`
	Up           bool            `json:"up"`
	Deleted      bool            `json:"deleted,omitempty"`
	BackendState string          `json:"backend_state,omitempty"`
	Online       bool            `json:"online"`
	ControlHost  string          `json:"control_host,omitempty"`
	Hostname     string          `json:"hostname,omitempty"`
	SelfIPs      []string        `json:"self_ips,omitempty"`
	HomeDERP     int             `json:"home_derp,omitempty"`
	HomeDERPCode string          `json:"home_derp_code,omitempty"`
	HomeDERPHost string          `json:"home_derp_host,omitempty"`
	ActiveDERPs  int             `json:"active_derps,omitempty"`
	Health       []string        `json:"health,omitempty"`
	Wake         mesh.WakeStats  `json:"wake,omitempty"`
	CorePing     *DiagPingResult `json:"core_ping,omitempty"`
	Peers        []DiagPeer      `json:"peers"`
	Error        string          `json:"error,omitempty"`
}

// DiagPingResult holds the result of a live disco ping from the running pen
// agent to its pen's core (tag:infra) peer.
type DiagPingResult struct {
	Target     string  `json:"target,omitempty"`
	IP         string  `json:"ip,omitempty"`
	OK         bool    `json:"ok"`
	LatencyMs  float64 `json:"latency_ms,omitempty"`
	Direct     bool    `json:"direct,omitempty"`
	Endpoint   string  `json:"endpoint,omitempty"`
	DERPRegion int     `json:"derp_region,omitempty"`
	DERPCode   string  `json:"derp_code,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// DiagPeer summarizes one peer node visible to the local pen agent.
type DiagPeer struct {
	HostName      string   `json:"hostname"`
	DNSName       string   `json:"dns_name,omitempty"`
	IPs           []string `json:"ips,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Online        bool     `json:"online"`
	Active        bool     `json:"active"`
	Connection    string   `json:"connection"` // "direct", "relay", or "idle"
	CurAddr       string   `json:"cur_addr,omitempty"`
	Relay         string   `json:"relay,omitempty"`
	LastHandshake string   `json:"last_handshake,omitempty"`
	LastWrite     string   `json:"last_write,omitempty"`
	RxBytes       int64    `json:"rx_bytes"`
	TxBytes       int64    `json:"tx_bytes"`
}

const maxDiagResponseBytes = 256 << 10 // 256 KiB

func (a *Agent) collectDiag(ctx context.Context, probe bool) (*DiagReport, error) {
	a.mu.Lock()
	rep := &DiagReport{
		Zone:        a.Cfg.Zone,
		Up:          a.up && !a.deleted,
		Deleted:     a.deleted,
		ControlHost: link.HostOf(a.Cfg.LoginServer),
		Hostname:    a.Cfg.Hostname,
		SelfIPs:     append([]string(nil), a.ips...),
		Error:       a.err,
		Peers:       []DiagPeer{},
	}
	a.mu.Unlock()

	if a.WakeStats != nil {
		rep.Wake = a.WakeStats()
	}
	if rep.Deleted || a.Node == nil {
		return rep, nil
	}

	lc, err := a.Node.LocalClient()
	if err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	st, err := lc.Status(ctx)
	if err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	if st == nil {
		return rep, nil
	}

	rep.BackendState = st.BackendState
	if len(st.Health) > 0 {
		rep.Health = make([]string, 0, len(st.Health))
		for _, h := range st.Health {
			if s := penapi.SanitizeAPIErrorMsg(h); s != "" {
				rep.Health = append(rep.Health, s)
			}
		}
	}
	if st.Self != nil {
		rep.Online = st.Self.Online
		if st.Self.HostName != "" {
			rep.Hostname = st.Self.HostName
		}
		if len(st.Self.TailscaleIPs) > 0 {
			ips := make([]string, 0, len(st.Self.TailscaleIPs))
			for _, ip := range st.Self.TailscaleIPs {
				ips = append(ips, ip.Unmap().String())
			}
			rep.SelfIPs = ips
		}
		rep.HomeDERPCode = strings.TrimSpace(st.Self.Relay)
	}

	if sys := a.Node.Sys(); sys != nil {
		if mc, ok := sys.MagicSock.GetOK(); ok && mc != nil {
			rep.ActiveDERPs = mc.DERPs()
		}
	}

	if dm, derr := lc.CurrentDERPMap(ctx); derr == nil && dm != nil {
		for _, reg := range dm.Regions {
			if reg == nil {
				continue
			}
			if rep.HomeDERPCode != "" && strings.EqualFold(reg.RegionCode, rep.HomeDERPCode) {
				rep.HomeDERP = int(reg.RegionID)
				for _, dn := range reg.Nodes {
					if dn != nil && !dn.STUNOnly && dn.HostName != "" {
						rep.HomeDERPHost = dn.HostName
						break
					}
				}
				break
			}
		}
	}

	liveUp, _, reason := mesh.EvaluateLiveNodeStatus(st, a.Cfg.DNSServer)
	if !liveUp {
		rep.Up = false
		if reason != "" {
			rep.Error = reason
		}
	}

	rep.Peers = buildDiagPeers(st)

	if probe && st.BackendState == "Running" {
		coreIP, ok := mesh.ResolvePenDNSIP(st, a.Cfg.DNSServer)
		pingRes := &DiagPingResult{
			Target: "home." + a.Cfg.Zone,
		}
		if !ok {
			pingRes.Error = "core pen peer not found in mesh status"
		} else {
			pingRes.IP = coreIP.Unmap().String()
			pctx, pcancel := context.WithTimeout(ctx, 3*time.Second)
			pr, perr := lc.Ping(pctx, coreIP.Unmap(), tailcfg.PingDisco)
			pcancel()
			if perr != nil {
				pingRes.Error = penapi.SanitizeAPIErrorMsg(perr.Error())
			} else if pr == nil {
				pingRes.Error = "empty ping response"
			} else if pr.Err != "" {
				pingRes.Error = penapi.SanitizeAPIErrorMsg(pr.Err)
			} else {
				pingRes.OK = true
				pingRes.LatencyMs = pr.LatencySeconds * 1000
				pingRes.Endpoint = pr.Endpoint
				pingRes.Direct = pr.Endpoint != ""
				pingRes.DERPRegion = int(pr.DERPRegionID)
				pingRes.DERPCode = pr.DERPRegionCode
			}
		}
		rep.CorePing = pingRes
	}

	return rep, nil
}

func buildDiagPeers(st *ipnstate.Status) []DiagPeer {
	if st == nil || len(st.Peer) == 0 {
		return []DiagPeer{}
	}
	peers := make([]DiagPeer, 0, len(st.Peer))
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		dp := DiagPeer{
			HostName: p.HostName,
			DNSName:  strings.TrimSuffix(p.DNSName, "."),
			Online:   p.Online,
			Active:   p.Active,
			CurAddr:  p.CurAddr,
			Relay:    strings.TrimSpace(p.Relay),
			RxBytes:  p.RxBytes,
			TxBytes:  p.TxBytes,
		}
		for _, ip := range p.TailscaleIPs {
			ip = ip.Unmap()
			if ip.Is4() {
				dp.IPs = append(dp.IPs, ip.String())
			}
		}
		if len(dp.IPs) == 0 {
			for _, ip := range p.TailscaleIPs {
				dp.IPs = append(dp.IPs, ip.Unmap().String())
			}
		}
		if p.Tags != nil {
			for _, tag := range p.Tags.All() {
				dp.Tags = append(dp.Tags, tag)
			}
		}
		switch {
		case dp.CurAddr != "":
			dp.Connection = "direct"
		case dp.Relay != "":
			dp.Connection = "relay"
		default:
			dp.Connection = "idle"
		}
		if !p.LastHandshake.IsZero() {
			dp.LastHandshake = p.LastHandshake.UTC().Format(time.RFC3339)
		}
		if !p.LastWrite.IsZero() {
			dp.LastWrite = p.LastWrite.UTC().Format(time.RFC3339)
		}
		peers = append(peers, dp)
	}
	sort.Slice(peers, func(i, j int) bool {
		ri, rj := peerRoleRank(peers[i].Tags), peerRoleRank(peers[j].Tags)
		if ri != rj {
			return ri < rj
		}
		ni := strings.ToLower(peers[i].HostName)
		nj := strings.ToLower(peers[j].HostName)
		if ni != nj {
			return ni < nj
		}
		return strings.ToLower(peers[i].DNSName) < strings.ToLower(peers[j].DNSName)
	})
	return peers
}

func peerRoleRank(tags []string) int {
	for _, t := range tags {
		if t == "tag:infra" {
			return 0
		}
	}
	for _, t := range tags {
		if t == "tag:server" {
			return 1
		}
	}
	return 2
}

// ProbeDiag fetches an authenticated diagnostic snapshot from a running pen
// agent's loopback /diag endpoint. When probe is true, the agent runs a live
// disco ping to its core pen peer.
func ProbeDiag(dir string, cfg *state.AgentConfig, probe bool, timeout time.Duration) (*DiagReport, EndpointState, error) {
	if cfg == nil {
		return nil, EndpointDown, fmt.Errorf("missing agent config")
	}
	if _, ok := state.ParseStrictHogmanPort(cfg.ProxyAddr); !ok {
		return nil, EndpointDown, fmt.Errorf("invalid local proxy address %q", cfg.ProxyAddr)
	}
	tokBytes, tokErr := os.ReadFile(filepath.Join(dir, state.StatusTokenFilename))
	token := strings.TrimSpace(string(tokBytes))

	nonce, err := state.GenerateHexToken(16)
	if err != nil {
		return nil, EndpointDown, err
	}
	diagURL := cfg.ProxyURL() + "/diag"
	if probe {
		diagURL += "?probe=1"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, diagURL, nil)
	if err != nil {
		return nil, EndpointDown, err
	}
	req.Header.Set("X-Hogman-Challenge", nonce)
	if tokErr == nil && token != "" {
		req.Header.Set("X-Hogman-Client-Proof", state.ComputeStatusClientProof(token, nonce, cfg.Zone))
	}
	client := &http.Client{
		Timeout:       timeout,
		Transport:     LoopbackStatusTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, EndpointDown, err
	}
	defer resp.Body.Close()

	if tokErr != nil || token == "" {
		return nil, EndpointSquatted, fmt.Errorf("missing agent status token for %s", cfg.Zone)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, EndpointUp, fmt.Errorf("running agent for %s does not support diagnostics yet; run 'hogman restart %s'", cfg.Zone, cfg.Zone)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, EndpointSquatted, fmt.Errorf("agent diagnostics failed with HTTP %d on %s", resp.StatusCode, cfg.ProxyAddr)
	}

	gotProof := strings.TrimSpace(resp.Header.Get("X-Hogman-Proof"))
	wantProof := state.ComputeStatusProof(token, nonce, cfg.Zone)
	if gotProof == "" || !hmac.Equal([]byte(gotProof), []byte(wantProof)) {
		return nil, EndpointSquatted, fmt.Errorf("invalid agent proof on %s", cfg.ProxyAddr)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDiagResponseBytes+1))
	if err != nil {
		return nil, EndpointSquatted, err
	}
	if len(raw) > maxDiagResponseBytes {
		return nil, EndpointSquatted, fmt.Errorf("agent diagnostics response exceeded %d bytes", maxDiagResponseBytes)
	}
	var rep DiagReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, EndpointSquatted, err
	}
	if rep.Zone != cfg.Zone {
		return nil, EndpointSquatted, fmt.Errorf("agent zone mismatch on %s (got %q)", cfg.ProxyAddr, rep.Zone)
	}
	if rep.Deleted {
		return &rep, EndpointDeleted, nil
	}
	return &rep, EndpointUp, nil
}
