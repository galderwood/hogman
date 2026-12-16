package dashboard

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

type serverPortShareRequest struct {
	PrimaryZone        string   `json:"primary_zone"`
	ConsoleFQDN        string   `json:"console_fqdn"`
	TargetZone         string   `json:"target_zone,omitempty"`
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	ConfirmPort        bool     `json:"confirm_port,omitempty"`
}

type serverPortShareStopRequest struct {
	PrimaryZone string `json:"primary_zone"`
	ConsoleFQDN string `json:"console_fqdn"`
	TargetZone  string `json:"target_zone,omitempty"`
	Name        string `json:"name,omitempty"`
	SubPen      string `json:"subpen,omitempty"`
	ID          int64  `json:"id,omitempty"`
}

func (s *Server) handlePortShares(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodGet, "/pen-lock/dashboard/port-shares", nil)
}

func (s *Server) handleApprovePortShare(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req agent.PenLockApprovePortShareReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	req.VerifiedPortShareSAS = strings.TrimSpace(req.VerifiedPortShareSAS)
	if err := penlock.ValidatePortShareNameForOwner(req.SubPen, req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if req.VerifiedPortShareSAS == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "verified_port_share_sas is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/approve-port-share", req)
}

func (s *Server) handleRemovePortShare(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req agent.PenLockRemovePortShareReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "name is required"})
		return
	}
	if err := penlock.ValidatePortShareNameForOwner(req.SubPen, req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/remove-port-share", req)
}

func (s *Server) handleTunnelsList(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	s.proxyAgentJSON(w, r, pen, 15*time.Second, http.MethodGet, "/pen-lock/tunnels", nil)
}

func (s *Server) handleTunnelsStart(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req agent.TunnelStartReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(req.SubPen, req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if req.LocalPort != 0 && req.LocalPort < portshare.MinSharePort {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("local_port must be >= %d", portshare.MinSharePort)})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/tunnels/start", req)
}

func (s *Server) handleTunnelsStop(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req agent.TunnelStopReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(req.SubPen, req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/tunnels/stop", req)
}

func (s *Server) handleMachinePortShare(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req agent.DashboardMachinePortShareReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ConsoleFQDN = fqdn
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	req.Proto = strings.ToLower(strings.TrimSpace(req.Proto))
	req.Note = strings.TrimSpace(req.Note)
	if err := penlock.ValidatePortShareNameForOwner(req.SubPen, req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if err := portshare.ValidateProto(req.Proto); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if err := portshare.ValidatePortList(req.Ports, true, nil); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/port-share", req)
}

func (s *Server) handleMachinePortShareStop(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req agent.DashboardMachinePortShareStopReq
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ConsoleFQDN = fqdn
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "name is required"})
		return
	}
	if err := penlock.ValidatePortShareNameForOwner(req.SubPen, req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/port-share/stop", req)
}

func (s *Server) handleServerPortShare(w http.ResponseWriter, r *http.Request) {
	var req serverPortShareRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	primaryPen, ok := s.resolvePenByZone(w, req.PrimaryZone)
	if !ok {
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	rawTarget := strings.ToLower(strings.TrimSpace(req.TargetZone))
	if rawTarget != "" && rawTarget != primaryPen.Zone {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "game/port shares must target the server's primary pen"})
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if err := portshare.ValidateProto(proto); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if err := portshare.ValidatePortList(req.Ports, true, nil); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, primaryPen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/port-share", agent.DashboardMachinePortShareReq{
		ConsoleFQDN:        fqdn,
		Name:               name,
		SubPen:             subPen,
		Proto:              proto,
		Ports:              req.Ports,
		Note:               strings.TrimSpace(req.Note),
		AllowFragmentedUDP: req.AllowFragmentedUDP,
		ConfirmPort:        req.ConfirmPort,
	})
}

func (s *Server) handleServerPortShareStop(w http.ResponseWriter, r *http.Request) {
	var req serverPortShareStopRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	primaryPen, ok := s.resolvePenByZone(w, req.PrimaryZone)
	if !ok {
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	rawTarget := strings.ToLower(strings.TrimSpace(req.TargetZone))
	if rawTarget != "" && rawTarget != primaryPen.Zone {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "game/port shares must target the server's primary pen"})
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if name == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "name is required"})
		return
	}
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, primaryPen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/port-share/stop", agent.DashboardMachinePortShareStopReq{
		ConsoleFQDN: fqdn,
		Name:        name,
		SubPen:      subPen,
		ID:          req.ID,
	})
}
