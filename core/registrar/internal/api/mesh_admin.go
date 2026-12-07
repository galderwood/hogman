package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func (a *meshAPI) handleAdminMembers(w http.ResponseWriter, r *http.Request, c caller) {
	ms, err := a.svc.ListMembers()
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}

func (a *meshAPI) handleAdminHerd(w http.ResponseWriter, r *http.Request, c caller) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	for _, ch := range q {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
			writeError(a.logger, w, httpBad("search with the letters, digits and dashes a handle can have"))
			return
		}
	}
	if len(q) > 32 {
		writeError(a.logger, w, httpBad("search query is too long (max 32 characters)"))
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	const limit = 20
	ms, total, err := a.svc.ListHerd(q, limit, offset)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": ms, "total": total, "offset": offset, "limit": limit})
}

func (a *meshAPI) handleAdminMemberAction(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Reason string `json:"reason"`
		Role   string `json:"role"`
	}
	if !readOptionalJSON(w, r, &in) {
		return
	}
	handle := r.PathValue("handle")
	switch r.PathValue("action") {
	case "suspend":
		writeOK(a.logger, w, a.svc.Suspend(r.Context(), c.actor(), handle, in.Reason))
	case "resume":
		writeOK(a.logger, w, a.svc.Resume(r.Context(), c.actor(), handle))
	case "kick":
		rep, err := a.svc.Kick(r.Context(), c.actor(), handle, in.Reason)
		if err != nil {
			writeError(a.logger, w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	case "role":
		writeOK(a.logger, w, a.svc.SetRole(r.Context(), c.actor(), handle, in.Role))
	default:
		writeError(a.logger, w, httpNotFound("unknown action"))
	}
}

func (a *meshAPI) handleAdminDevices(w http.ResponseWriter, r *http.Request, c caller) {
	ds, err := a.svc.ListLiveDevices()
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	byID := a.svc.PresenceSnapshot(r.Context())
	out := make([]DeviceView, 0, len(ds))
	for _, d := range ds {
		online, lastSeen := nodePresence(byID, d.HSNodeID)
		out = append(out, DeviceView{Device: d, Online: online, LastSeen: lastSeen})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *meshAPI) handleAdminDeviceKeys(w http.ResponseWriter, r *http.Request, c caller) {
	keys, err := a.svc.ListAdminOpenDeviceKeys(c.actor())
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

func (a *meshAPI) handleAdminInvites(w http.ResponseWriter, r *http.Request, c caller) {
	if r.URL.Query().Get("open") == "1" {
		invs, err := a.svc.ListOpenInvites(100)
		if err != nil {
			writeError(a.logger, w, err)
			return
		}
		writeJSON(w, http.StatusOK, inviteViews(invs))
		return
	}
	invs, err := a.svc.ListInvites(nil)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, inviteViews(invs))
}

func (a *meshAPI) writePenCodeView(w http.ResponseWriter, status int, view *registrar.PenCodeView) {
	out := struct {
		*registrar.PenCodeView
		QRSVG string `json:"qr_svg,omitempty"`
	}{PenCodeView: view}
	if view.URL != "" {
		if svg, err := qrSVG(view.URL); err == nil {
			out.QRSVG = svg
		} else {
			a.logger.Warn("pen code QR generation failed", "err", err)
		}
	}
	writeJSON(w, status, out)
}

func (a *meshAPI) handleAdminGetPenCode(w http.ResponseWriter, r *http.Request, c caller) {
	view, err := a.svc.PenCodeStatus(c.actor())
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	a.writePenCodeView(w, http.StatusOK, view)
}

func (a *meshAPI) handleAdminOpenPenCode(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		TTL     string `json:"ttl"`
		MaxUses int    `json:"max_uses"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ttl, err := registrar.ParsePenCodeTTL(in.TTL)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	view, err := a.svc.OpenPenCode(c.actor(), ttl, in.MaxUses)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	a.writePenCodeView(w, http.StatusCreated, view)
}

func (a *meshAPI) handleAdminExtendPenCode(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		TTL string `json:"ttl"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ttl, err := registrar.ParsePenCodeTTL(in.TTL)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	view, err := a.svc.ExtendPenCode(c.actor(), ttl)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	a.writePenCodeView(w, http.StatusOK, view)
}

func (a *meshAPI) handleAdminClosePenCode(w http.ResponseWriter, r *http.Request, c caller) {
	if err := a.svc.ClosePenCode(c.actor()); err != nil {
		writeError(a.logger, w, err)
		return
	}
	view, err := a.svc.PenCodeStatus(c.actor())
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	a.writePenCodeView(w, http.StatusOK, view)
}

func (a *meshAPI) handleAdminRevokePenCodeMembers(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		PenCodeID int64 `json:"pen_code_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	rep, err := a.svc.RevokePenCodeMembers(r.Context(), c.actor(), in.PenCodeID)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *meshAPI) handleAdminAudit(w http.ResponseWriter, r *http.Request, c caller) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 1000 {
		n = 100
	}
	entries, err := a.svc.ListAuditLog(n)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}
