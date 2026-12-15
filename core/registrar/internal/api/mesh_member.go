package api

import (
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/stats"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// --------------------------------------------------------------- mesh API --

type meshAPI struct {
	svc    *registrar.Service
	logger *slog.Logger
}

func (a *meshAPI) routes() http.Handler {
	mux := http.NewServeMux()
	reg := func(pattern string, pol routePolicy, fn func(w http.ResponseWriter, r *http.Request, c caller)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			c := r.Context().Value(ctxKey{}).(caller)
			if err := enforceRoutePolicy(pol, c, a.svc.IsRenewOnly()); err != nil {
				writeError(a.logger, w, err)
				return
			}
			fn(w, r, c)
		})
	}

	// Member routes
	reg("GET /api/me", routePolicy{Device: deviceAny, AllowRenewOnly: true}, a.handleMe)
	reg("PUT /api/me/dashboard-host", routePolicy{}, a.handleSetDashboardHost)
	reg("POST /api/billing/renew-token", routePolicy{Role: roleAdmin, AllowRenewOnly: true}, a.handleRenewToken)
	reg("POST /api/pen/delete-token", routePolicy{Role: roleOwner, AllowRenewOnly: true}, a.handlePenDeleteToken)
	reg("POST /api/devices", routePolicy{}, a.handleCreateDevice)
	reg("DELETE /api/devices/{id}", routePolicy{Device: deviceAny}, a.handleDeleteDevice)
	reg("GET /api/device-keys", routePolicy{}, a.handleListDeviceKeys)
	reg("DELETE /api/device-keys/{id}", routePolicy{}, a.handleCancelDeviceKey)
	reg("POST /api/names", routePolicy{Device: deviceAny}, a.handleClaimName)
	reg("PATCH /api/names/{name}", routePolicy{}, a.handleUpdateNameNote)
	reg("DELETE /api/names/{name}", routePolicy{Device: deviceAny}, a.handleReleaseName)
	reg("POST /api/acme/txt", routePolicy{Device: deviceAny}, a.handleSetACMETXT)
	reg("DELETE /api/acme/txt", routePolicy{Device: deviceAny}, a.handleDeleteACMETXT)
	reg("POST /api/acme/eab", routePolicy{Device: deviceAny}, a.handleMintACMEEAB)
	reg("GET /api/directory", routePolicy{Device: deviceAny}, a.handleDirectory)
	reg("POST /api/invites", routePolicy{}, a.handleCreateInvite)
	reg("DELETE /api/invites/{id}", routePolicy{}, a.handleRevokeInvite)

	// Admin routes
	reg("GET /api/admin/members", routePolicy{Role: roleAdmin}, a.handleAdminMembers)
	reg("GET /api/admin/herd", routePolicy{Role: roleAdmin}, a.handleAdminHerd)
	reg("POST /api/admin/members/{handle}/{action}", routePolicy{Role: roleAdmin}, a.handleAdminMemberAction)
	reg("GET /api/admin/devices", routePolicy{Role: roleAdmin}, a.handleAdminDevices)
	reg("GET /api/admin/device-keys", routePolicy{Role: roleAdmin}, a.handleAdminDeviceKeys)
	reg("GET /api/admin/invites", routePolicy{Role: roleAdmin}, a.handleAdminInvites)
	reg("GET /api/admin/pen-code", routePolicy{Role: roleAdmin}, a.handleAdminGetPenCode)
	reg("POST /api/admin/pen-code", routePolicy{Role: roleAdmin}, a.handleAdminOpenPenCode)
	reg("POST /api/admin/pen-code/extend", routePolicy{Role: roleAdmin}, a.handleAdminExtendPenCode)
	reg("DELETE /api/admin/pen-code", routePolicy{Role: roleAdmin}, a.handleAdminClosePenCode)
	reg("POST /api/admin/pen-code/revoke-members", routePolicy{Role: roleAdmin}, a.handleAdminRevokePenCodeMembers)
	reg("GET /api/admin/audit", routePolicy{Role: roleAdmin}, a.handleAdminAudit)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "" {
			pattern = stats.OtherRoute
		}
		t0 := time.Now()
		rec := stats.NewStatusRecorder(w)
		mux.ServeHTTP(rec, r)
		a.svc.Stats().MeshHTTP.Record(pattern, rec.Status(), time.Since(t0))
	})
}

func (a *meshAPI) handleMe(w http.ResponseWriter, r *http.Request, c caller) {
	s := a.svc
	if c.device.Kind == "server" {
		writeJSON(w, http.StatusOK, map[string]any{
			"member": c.member, "this_device": c.device, "zone": s.Zone(),
			"network": s.NetworkInfo(),
		})
		return
	}
	devs, err := s.ListMemberDevices(c.member.ID)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	names, err := s.ListNames()
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	mine := []*store.Name{}
	for _, n := range names {
		if n.MemberID == c.member.ID && n.RetiredAt == nil {
			mine = append(mine, n)
		}
	}
	invs, err := s.ListInvites(&c.member.ID)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	act := c.actor()
	pendingKeys, err := s.ListOpenDeviceKeys(act)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	resp := map[string]any{
		"member": c.member, "this_device": c.device, "devices": devs,
		"pending_device_keys":    pendingKeys,
		"device_key_ttl_seconds": int64(s.DeviceKeyTTL().Seconds()),
		"names":                  mine,
		"invites":                inviteViews(invs), "zone": s.Zone(),
		"can_invite": act.IsAdmin() || s.MembersCanInvite(),
		"is_admin":   act.IsAdmin(), "is_owner": act.IsOwner(),
		"network": s.NetworkInfo(),
	}
	if c.device.AdminHost != "" {
		resp["dashboard_host"] = c.device.AdminHost
	}
	if act.IsAdmin() {
		n, err := s.CountOwners()
		if err != nil {
			writeError(a.logger, w, err)
			return
		}
		resp["owners"] = n
		resp["pen_code_supported"] = true
	}
	if view := s.Billing().View(act.IsAdmin()); view != nil {
		resp["billing"] = *view
	}
	if act.IsOwner() && c.member.Status == "active" {
		delView, err := s.PenDeleteView(c.member.Handle)
		if err != nil {
			writeError(a.logger, w, err)
			return
		}
		if delView != nil {
			resp["pen_delete"] = *delView
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *meshAPI) handleSetDashboardHost(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		DashboardHost string `json:"dashboard_host"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	host, err := a.svc.SetDeviceDashboardHost(c.device, in.DashboardHost)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dashboard_host": host})
}

func (a *meshAPI) handleRenewToken(w http.ResponseWriter, r *http.Request, c caller) {
	renewURL, exp, err := a.svc.MintRenewToken(c.actor())
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url":        renewURL,
		"expires_at": exp.UTC().Format(time.RFC3339),
	})
}

func (a *meshAPI) handlePenDeleteToken(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Confirm string `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	delURL, exp, err := a.svc.MintPenDeleteToken(c.actor(), in.Confirm)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url":        delURL,
		"expires_at": exp.UTC().Format(time.RFC3339),
	})
}

func (a *meshAPI) handleCreateDevice(w http.ResponseWriter, r *http.Request, c caller) {
	s := a.svc
	var in struct {
		Kind string `json:"kind"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	issued, err := s.IssueDeviceCodeRecord(r.Context(), c.actor(), c.member.Handle, in.Kind, registrar.DeviceKeyOptions{})
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	link := issued.JoinLink
	out := map[string]any{
		"id": issued.ID, "code": issued.Code, "short_join": issued.ShortJoin,
		"created_at": issued.CreatedAt, "expires_at": issued.ExpiresAt,
		"login_server": s.LoginServer(),
		"kind":         in.Kind, "join_link": link,
	}
	if svg, err := qrSVG(link); err == nil {
		out["join_qr_svg"] = svg
	} else {
		a.logger.Warn("device link QR generation failed", "err", err)
	}
	writeJSON(w, http.StatusCreated, out)
}

func (a *meshAPI) handleListDeviceKeys(w http.ResponseWriter, r *http.Request, c caller) {
	keys, err := a.svc.ListOpenDeviceKeys(c.actor())
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

func (a *meshAPI) handleCancelDeviceKey(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	writeOK(a.logger, w, a.svc.CancelDeviceKey(r.Context(), c.actor(), id))
}

func (a *meshAPI) handleDeleteDevice(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if c.device.Kind == "server" && id != c.device.ID {
		writeError(a.logger, w, httpForbidden("a server can only remove itself"))
		return
	}
	onlyName := strings.TrimSpace(r.URL.Query().Get("only_name"))
	if id == c.device.ID {
		if onlyName != "" {
			writeError(a.logger, w, httpBad("only_name is not valid for self-removal"))
			return
		}
		if err := a.svc.SelfRemoveDevice(c.actor(), id); err != nil {
			writeError(a.logger, w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
		return
	}
	if onlyName != "" {
		writeOK(a.logger, w, a.svc.RemoveDeviceIfSoleName(r.Context(), c.actor(), id, onlyName))
		return
	}
	writeOK(a.logger, w, a.svc.RemoveDevice(r.Context(), c.actor(), id))
}

func (a *meshAPI) handleClaimName(w http.ResponseWriter, r *http.Request, c caller) {
	s := a.svc
	var in struct {
		Name     string  `json:"name"`
		DeviceID int64   `json:"device_id"`
		Note     *string `json:"note"`
		Private  bool    `json:"private"`
		New      bool    `json:"new,omitempty"`
		Unlisted *bool   `json:"unlisted,omitempty"`
		PenOnly  *bool   `json:"pen_only,omitempty"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Private && strings.TrimSpace(in.Name) != "" {
		writeError(a.logger, w, httpBad("cannot pass both name and private"))
		return
	}
	if in.New && !in.Private {
		writeError(a.logger, w, httpBad("new: true requires private: true"))
		return
	}
	opts := registrar.NameClaimOptions{
		Unlisted:    in.Unlisted,
		PenOnly:     in.PenOnly,
		AllocateNew: in.New,
	}
	var (
		fqdn  string
		flags store.NameFlags
		err   error
	)
	if c.device.Kind == "server" {
		if in.DeviceID != 0 && in.DeviceID != c.device.ID {
			writeError(a.logger, w, httpForbidden("a server can only name itself"))
			return
		}
		if in.Private {
			fqdn, flags, err = s.ServerClaimPrivate(c.actor(), c.device, in.Note, opts)
		} else {
			fqdn, flags, err = s.ServerClaim(c.actor(), c.device, in.Name, in.Note, opts)
		}
	} else {
		if in.Private {
			fqdn, flags, err = s.ClaimPrivate(c.actor(), c.member.Handle, in.DeviceID, in.Note, opts)
		} else {
			fqdn, flags, err = s.Claim(c.actor(), c.member.Handle, in.Name, in.DeviceID, in.Note, opts)
		}
	}
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	resp := map[string]any{"name": fqdn}
	if flags.Private {
		resp["private"] = true
	}
	if flags.Unlisted {
		resp["unlisted"] = true
	}
	if flags.PenOnly {
		resp["pen_only"] = true
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *meshAPI) handleUpdateNameNote(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Note *string `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Note == nil {
		writeError(a.logger, w, httpBad("missing note"))
		return
	}
	cleaned, err := a.svc.UpdateNote(c.actor(), r.PathValue("name"), *in.Note)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note": cleaned})
}

func (a *meshAPI) handleReleaseName(w http.ResponseWriter, r *http.Request, c caller) {
	if c.device.Kind == "server" {
		writeOK(a.logger, w, a.svc.ServerRelease(c.actor(), c.device, r.PathValue("name")))
		return
	}
	writeOK(a.logger, w, a.svc.Release(c.actor(), r.PathValue("name")))
}

func (a *meshAPI) handleSetACMETXT(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Name       string               `json:"name"`
		Value      string               `json:"value"`
		AdminProof *acmeutil.AdminProof `json:"admin_proof,omitempty"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	fqdn, err := a.svc.ServerSetACMETXT(r.Context(), c.device, in.Name, in.Value, in.AdminProof)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"fqdn": fqdn})
}

func (a *meshAPI) handleDeleteACMETXT(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Name       string               `json:"name"`
		Value      string               `json:"value"`
		AdminProof *acmeutil.AdminProof `json:"admin_proof,omitempty"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := a.svc.ServerDeleteACMETXT(r.Context(), c.device, in.Name, in.Value, in.AdminProof); err != nil {
		writeError(a.logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *meshAPI) handleMintACMEEAB(w http.ResponseWriter, r *http.Request, c caller) {
	pair, err := a.svc.ServerMintACMEEAB(r.Context(), c.device)
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, pair)
}

func (a *meshAPI) handleDirectory(w http.ResponseWriter, r *http.Request, c caller) {
	s := a.svc
	names, err := s.ListResolvableNames()
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	byID := s.PresenceSnapshot(r.Context())
	// Count how many active names point at each device so the portal only offers
	// full server-device removal when this site is the sole name on that server.
	deviceNameCounts := make(map[int64]int, len(names))
	for _, n := range names {
		if n.DeviceID != nil {
			deviceNameCounts[*n.DeviceID]++
		}
	}
	actor := c.actor()
	out := make([]DirectoryEntry, 0, len(names))
	for _, n := range names {
		if n.Unlisted && n.MemberID != c.member.ID {
			continue
		}
		entry := DirectoryEntry{
			Name:     n.Name + "." + s.Zone(),
			Member:   n.Member,
			Note:     n.Note,
			Private:  n.Private,
			Unlisted: n.Unlisted,
			PenOnly:  n.PenOnly,
		}
		if n.DeviceKind == "server" {
			entry.Online, entry.LastSeen = nodePresence(byID, n.HSNodeID)
		}
		if c.device.Kind == "personal" && s.CanManageName(actor, n) {
			entry.CanManage = true
			entry.ShortName = n.Name
			if n.DeviceKind == "server" && n.DeviceID != nil && deviceNameCounts[*n.DeviceID] == 1 {
				id := *n.DeviceID
				entry.RemoveDeviceID = &id
			}
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *meshAPI) handleCreateInvite(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Role     string  `json:"role"`
		Note     string  `json:"note"`
		TTLHours float64 `json:"ttl_hours"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if math.IsNaN(in.TTLHours) || math.IsInf(in.TTLHours, 0) || in.TTLHours < 0 || in.TTLHours > 24*365 {
		writeError(a.logger, w, httpBad("ttl_hours must be between 0 and 8760"))
		return
	}
	inv, err := a.svc.MintInvite(c.actor(), in.Role, in.Note, time.Duration(in.TTLHours*float64(time.Hour)))
	if err != nil {
		writeError(a.logger, w, err)
		return
	}
	out := struct {
		*registrar.MintedInvite
		QRSVG string `json:"qr_svg,omitempty"`
	}{MintedInvite: inv}
	if svg, err := qrSVG(inv.URL); err == nil {
		out.QRSVG = svg
	} else {
		a.logger.Warn("invite link QR generation failed", "err", err)
	}
	writeJSON(w, http.StatusCreated, out)
}

func (a *meshAPI) handleRevokeInvite(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := pathID(w, r)
	if ok {
		writeOK(a.logger, w, a.svc.RevokeInvite(c.actor(), id))
	}
}
