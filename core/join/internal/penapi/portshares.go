package penapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
)

// MaxPortSharesListItems bounds the number of port-share DTOs accepted from a
// single GET /api/port-shares response (in addition to MaxHomeAPIRespBytes).
const MaxPortSharesListItems = 256

// PortShareDTO matches the control plane's JSON wire projection returned by
// GET/POST/PATCH /api/port-shares.
type PortShareDTO struct {
	ID                 int64    `json:"id"`
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	SubPenName         string   `json:"subpen_name,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	DeviceID           int64    `json:"device_id"`
	DeviceName         string   `json:"device_name"`
	NodePubKeyHex      string   `json:"node_pubkey_hex"`
	MemberID           int64    `json:"member_id"`
	MemberUID          string   `json:"member_uid"`
	MemberHandle       string   `json:"member_handle"`
	Note               string   `json:"note"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp"`
	Online             bool     `json:"online"`
	CreatedAt          int64    `json:"created_at"`
	CanManage          bool     `json:"can_manage"`
}

// CreatePortShareReq matches POST /api/port-shares.
type CreatePortShareReq struct {
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	DeviceID           int64    `json:"device_id,omitempty"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	ConfirmPort        bool     `json:"confirm_port,omitempty"`
}

// UpdatePortShareReq matches PATCH /api/port-shares/{id}.
type UpdatePortShareReq struct {
	Note *string `json:"note"`
}

// ListPortShares calls GET /api/port-shares with strict response byte and item caps.
func ListPortShares(ctx context.Context, c *http.Client, zone string) ([]PortShareDTO, int, error) {
	var out struct {
		PortShares []PortShareDTO `json:"port_shares"`
	}
	code, err := HomeAPICtx(ctx, c, zone, http.MethodGet, "/port-shares", nil, &out)
	if err != nil {
		return nil, code, err
	}
	if len(out.PortShares) > MaxPortSharesListItems {
		return nil, code, fmt.Errorf("penapi: port_shares count %d exceeds limit %d", len(out.PortShares), MaxPortSharesListItems)
	}
	if out.PortShares == nil {
		return []PortShareDTO{}, code, nil
	}
	return out.PortShares, code, nil
}

// CreatePortShare calls POST /api/port-shares.
func CreatePortShare(ctx context.Context, c *http.Client, zone string, req CreatePortShareReq) (PortShareDTO, int, error) {
	var out struct {
		PortShare PortShareDTO `json:"port_share"`
	}
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPost, "/port-shares", req, &out)
	if err != nil {
		return PortShareDTO{}, code, err
	}
	if out.PortShare.ID <= 0 {
		return PortShareDTO{}, code, errors.New("penapi: create port share returned empty port_share")
	}
	return out.PortShare, code, nil
}

// DeletePortShare calls DELETE /api/port-shares/{id}.
func DeletePortShare(ctx context.Context, c *http.Client, zone string, id int64) (int, error) {
	if id <= 0 {
		return 0, errors.New("penapi: port share id must be positive")
	}
	path := "/port-shares/" + strconv.FormatInt(id, 10)
	return HomeAPICtx(ctx, c, zone, http.MethodDelete, path, nil, nil)
}

// UpdatePortShareNote calls PATCH /api/port-shares/{id}.
func UpdatePortShareNote(ctx context.Context, c *http.Client, zone string, id int64, req UpdatePortShareReq) (PortShareDTO, int, error) {
	if id <= 0 {
		return PortShareDTO{}, 0, errors.New("penapi: port share id must be positive")
	}
	if req.Note == nil {
		return PortShareDTO{}, 0, errors.New("penapi: note is required")
	}
	var out struct {
		OK        bool         `json:"ok"`
		Note      string       `json:"note"`
		PortShare PortShareDTO `json:"port_share"`
	}
	path := "/port-shares/" + strconv.FormatInt(id, 10)
	code, err := HomeAPICtx(ctx, c, zone, http.MethodPatch, path, req, &out)
	if err != nil {
		return PortShareDTO{}, code, err
	}
	if out.PortShare.ID <= 0 {
		return PortShareDTO{}, code, errors.New("penapi: update port share returned empty port_share")
	}
	return out.PortShare, code, nil
}
