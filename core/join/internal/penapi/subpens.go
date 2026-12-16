package penapi

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// SubPenMemberView matches the control plane's JSON wire projection of one
// active member in a sub-pen.
type SubPenMemberView struct {
	MemberID int64  `json:"member_id"`
	UID      string `json:"uid"`
	Handle   string `json:"handle"`
	Role     string `json:"role"`
}

// SubPenView matches the control plane's JSON wire projection returned by
// /api/subpens and /api/me.
type SubPenView struct {
	ID               int64              `json:"id"`
	Slug             string             `json:"slug"`
	DisplayName      string             `json:"display_name"`
	Description      string             `json:"description,omitempty"`
	CreatedAt        int64              `json:"created_at"`
	DeletedAt        *int64             `json:"deleted_at,omitempty"`
	IsMember         bool               `json:"is_member"`
	MyRole           string             `json:"my_role,omitempty"`
	MemberCount      int                `json:"member_count"`
	ShareCount       int                `json:"share_count"`
	Members          []SubPenMemberView `json:"members"`
	SuspendedMembers []SubPenMemberView `json:"suspended_members,omitempty"`
}

// DirectoryEntry matches one entry returned by GET /api/directory.
type DirectoryEntry struct {
	Name           string `json:"name"`
	ShortName      string `json:"short_name,omitempty"`
	Member         string `json:"member"`
	Note           string `json:"note"`
	SubPen         string `json:"subpen,omitempty"`
	SubPenName     string `json:"subpen_name,omitempty"`
	Private        bool   `json:"private,omitempty"`
	Unlisted       bool   `json:"unlisted,omitempty"`
	PenOnly        bool   `json:"pen_only,omitempty"`
	Online         *bool  `json:"online,omitempty"`
	LastSeen       string `json:"last_seen,omitempty"`
	CanManage      bool   `json:"can_manage,omitempty"`
	RemoveDeviceID *int64 `json:"remove_device_id,omitempty"`
}

// ClaimNameRequest matches POST /api/names.
type ClaimNameRequest struct {
	Name     string `json:"name,omitempty"`
	Note     string `json:"note,omitempty"`
	DeviceID int64  `json:"device_id,omitempty"`
	SubPen   string `json:"subpen,omitempty"`
	Private  bool   `json:"private,omitempty"`
	Unlisted bool   `json:"unlisted,omitempty"`
	PenOnly  bool   `json:"pen_only,omitempty"`
}

// ClaimNameResponse matches the response of POST /api/names.
type ClaimNameResponse struct {
	Name     string `json:"name"`
	SubPen   string `json:"subpen,omitempty"`
	Private  bool   `json:"private,omitempty"`
	Unlisted bool   `json:"unlisted,omitempty"`
	PenOnly  bool   `json:"pen_only,omitempty"`
}

type CreateSubPenRequest struct {
	Slug          string   `json:"slug"`
	DisplayName   string   `json:"display_name,omitempty"`
	Description   string   `json:"description,omitempty"`
	MemberHandles []string `json:"member_handles,omitempty"`
}

type UpdateSubPenRequest struct {
	DisplayName *string `json:"display_name,omitempty"`
	Description *string `json:"description,omitempty"`
}

type AddSubPenMemberRequest struct {
	Handle string `json:"handle"`
	Role   string `json:"role,omitempty"`
}

type SetSubPenMemberRoleRequest struct {
	Role string `json:"role"`
}

type SubPenDeleteResult struct {
	OK                 bool     `json:"ok"`
	ReleasedShares     []string `json:"released_shares,omitempty"`
	ReleasedPortShares []string `json:"released_port_shares,omitempty"`
}

// ListSubPens calls GET /api/subpens (optionally with ?include_deleted=1).
func ListSubPens(ctx context.Context, c *http.Client, zone string, includeDeleted bool) ([]SubPenView, int, error) {
	path := "/subpens"
	if includeDeleted {
		path += "?include_deleted=1"
	}
	var out struct {
		SubPens []SubPenView `json:"subpens"`
	}
	code, err := HomeAPICtx(ctx, c, zone, http.MethodGet, path, nil, &out)
	if err != nil {
		return nil, code, err
	}
	return out.SubPens, code, nil
}

// CreateSubPen calls POST /api/subpens.
func CreateSubPen(ctx context.Context, c *http.Client, zone string, req CreateSubPenRequest) (SubPenView, int, error) {
	var out struct {
		SubPen SubPenView `json:"subpen"`
	}
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPost, "/subpens", req, &out)
	if err != nil {
		return SubPenView{}, code, err
	}
	return out.SubPen, code, nil
}

// UpdateSubPen calls PATCH /api/subpens/{slug}.
func UpdateSubPen(ctx context.Context, c *http.Client, zone, slug string, req UpdateSubPenRequest) (SubPenView, int, error) {
	var out struct {
		SubPen SubPenView `json:"subpen"`
	}
	path := "/subpens/" + url.PathEscape(strings.ToLower(strings.TrimSpace(slug)))
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPatch, path, req, &out)
	if err != nil {
		return SubPenView{}, code, err
	}
	return out.SubPen, code, nil
}

// DeleteSubPen calls DELETE /api/subpens/{slug} (optionally with ?force=1).
func DeleteSubPen(ctx context.Context, c *http.Client, zone, slug string, force bool) (SubPenDeleteResult, int, error) {
	var out SubPenDeleteResult
	path := "/subpens/" + url.PathEscape(strings.ToLower(strings.TrimSpace(slug)))
	if force {
		path += "?force=1"
	}
	code, err := HomeAPICtx(ctx, c, zone, http.MethodDelete, path, nil, &out)
	if err != nil {
		return SubPenDeleteResult{}, code, err
	}
	return out, code, nil
}

// AddSubPenMember calls POST /api/subpens/{slug}/members.
func AddSubPenMember(ctx context.Context, c *http.Client, zone, slug string, req AddSubPenMemberRequest) (SubPenView, int, error) {
	var out struct {
		SubPen SubPenView `json:"subpen"`
	}
	path := "/subpens/" + url.PathEscape(strings.ToLower(strings.TrimSpace(slug))) + "/members"
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPost, path, req, &out)
	if err != nil {
		return SubPenView{}, code, err
	}
	return out.SubPen, code, nil
}

// SetSubPenMemberRole calls PATCH /api/subpens/{slug}/members/{handle}.
func SetSubPenMemberRole(ctx context.Context, c *http.Client, zone, slug, handle string, req SetSubPenMemberRoleRequest) (SubPenView, int, error) {
	var out struct {
		SubPen SubPenView `json:"subpen"`
	}
	path := "/subpens/" + url.PathEscape(strings.ToLower(strings.TrimSpace(slug))) +
		"/members/" + url.PathEscape(strings.ToLower(strings.TrimSpace(handle)))
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPatch, path, req, &out)
	if err != nil {
		return SubPenView{}, code, err
	}
	return out.SubPen, code, nil
}

// RemoveSubPenMember calls DELETE /api/subpens/{slug}/members/{handle} (optionally with ?force=1).
func RemoveSubPenMember(ctx context.Context, c *http.Client, zone, slug, handle string, force bool) (SubPenDeleteResult, int, error) {
	var out SubPenDeleteResult
	path := "/subpens/" + url.PathEscape(strings.ToLower(strings.TrimSpace(slug))) +
		"/members/" + url.PathEscape(strings.ToLower(strings.TrimSpace(handle)))
	if force {
		path += "?force=1"
	}
	code, err := HomeAPICtx(ctx, c, zone, http.MethodDelete, path, nil, &out)
	if err != nil {
		return SubPenDeleteResult{}, code, err
	}
	return out, code, nil
}

// ClaimName calls POST /api/names.
func ClaimName(ctx context.Context, c *http.Client, zone string, req ClaimNameRequest) (ClaimNameResponse, int, error) {
	var out ClaimNameResponse
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPost, "/names", req, &out)
	if err != nil {
		return ClaimNameResponse{}, code, err
	}
	return out, code, nil
}
