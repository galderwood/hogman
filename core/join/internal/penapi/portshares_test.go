package penapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestPortSharesClientCRUDErrorSanitizationAndCaps(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	const pubHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	var gotCreateBody map[string]any
	var gotPatchBody map[string]any
	deletedID := ""

	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "home."+zone {
			t.Fatalf("unexpected host %q", r.URL.Host)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/port-shares":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{
					"port_shares": [{
						"id": 7,
						"name": "valheim",
						"subpen": "game-night",
						"subpen_name": "Game Night",
						"proto": "udp",
						"ports": [2456, 2457],
						"device_id": 42,
						"device_name": "homebox",
						"node_pubkey_hex": "` + pubHex + `",
						"member_id": 3,
						"member_uid": "01950a10-0000-7000-8000-000000000001",
						"member_handle": "alice",
						"note": "Friday realm",
						"allow_fragmented_udp": true,
						"online": true,
						"created_at": 1760000000,
						"can_manage": true
					}]
				}`)),
			}, nil

		case r.Method == http.MethodPost && r.URL.Path == "/api/port-shares":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotCreateBody)
			if gotCreateBody["confirm_port"] != true && slices.Contains([]any{float64(25575)}, gotCreateBody["ports"].([]any)[0]) {
				return &http.Response{
					StatusCode: http.StatusConflict,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"code":"port_confirmation_required","error":"port 25575\u001b[31m requires confirm_port"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{
					"port_share": {
						"id": 9,
						"name": "minecraft",
						"proto": "tcp",
						"ports": [25565],
						"device_id": 42,
						"device_name": "homebox",
						"node_pubkey_hex": "` + pubHex + `",
						"member_id": 3,
						"member_uid": "01950a10-0000-7000-8000-000000000001",
						"member_handle": "alice",
						"note": "Survival",
						"allow_fragmented_udp": false,
						"online": true,
						"created_at": 1760000010,
						"can_manage": true
					}
				}`)),
			}, nil

		case r.Method == http.MethodPatch && r.URL.Path == "/api/port-shares/9":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotPatchBody)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{
					"ok": true,
					"note": "Updated note",
					"port_share": {
						"id": 9,
						"name": "minecraft",
						"proto": "tcp",
						"ports": [25565],
						"note": "Updated note",
						"can_manage": true
					}
				}`)),
			}, nil

		case r.Method == http.MethodDelete && r.URL.Path == "/api/port-shares/9":
			deletedID = "9"
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil

		default:
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader(`{"error":"not found"}`)),
			}, nil
		}
	})}

	// 1. ListPortShares
	list, code, err := ListPortShares(context.Background(), hc, zone)
	if err != nil || code != http.StatusOK || len(list) != 1 {
		t.Fatalf("ListPortShares = (%+v, %d, %v)", list, code, err)
	}
	if list[0].ID != 7 || list[0].Name != "valheim" || list[0].SubPen != "game-night" ||
		!slices.Equal(list[0].Ports, []uint16{2456, 2457}) || list[0].NodePubKeyHex != pubHex ||
		!list[0].AllowFragmentedUDP || !list[0].CanManage || !list[0].Online {
		t.Fatalf("unexpected PortShareDTO: %+v", list[0])
	}

	// 2. CreatePortShare -> 409 confirmation error gets sanitized via SanitizeAPIErrorMsg
	_, code, err = CreatePortShare(context.Background(), hc, zone, CreatePortShareReq{
		Name:     "rcon",
		Proto:    "tcp",
		Ports:    []uint16{25575},
		DeviceID: 42,
	})
	var he *HomeAPIError
	if code != http.StatusConflict || !errors.As(err, &he) || he.Code != "port_confirmation_required" {
		t.Fatalf("expected 409 port_confirmation_required, got (%d, %v)", code, err)
	}
	if strings.Contains(he.Msg, "\x1b") {
		t.Fatalf("unsanitized control escape in error msg: %q", he.Msg)
	}

	// 3. CreatePortShare success
	created, code, err := CreatePortShare(context.Background(), hc, zone, CreatePortShareReq{
		Name:        "minecraft",
		Proto:       "tcp",
		Ports:       []uint16{25565},
		DeviceID:    42,
		Note:        "Survival",
		ConfirmPort: true,
	})
	if err != nil || code != http.StatusCreated || created.ID != 9 || created.Name != "minecraft" {
		t.Fatalf("CreatePortShare = (%+v, %d, %v)", created, code, err)
	}
	if gotCreateBody["device_id"] != float64(42) || gotCreateBody["confirm_port"] != true {
		t.Fatalf("unexpected CreatePortShare request JSON: %+v", gotCreateBody)
	}

	// 4. UpdatePortShareNote
	note := "Updated note"
	updated, code, err := UpdatePortShareNote(context.Background(), hc, zone, 9, UpdatePortShareReq{Note: &note})
	if err != nil || code != http.StatusOK || updated.Note != "Updated note" {
		t.Fatalf("UpdatePortShareNote = (%+v, %d, %v)", updated, code, err)
	}
	if gotPatchBody["note"] != "Updated note" {
		t.Fatalf("unexpected PATCH body: %+v", gotPatchBody)
	}
	if _, _, err := UpdatePortShareNote(context.Background(), hc, zone, 0, UpdatePortShareReq{Note: &note}); err == nil {
		t.Fatal("expected error for non-positive id in UpdatePortShareNote")
	}
	if _, _, err := UpdatePortShareNote(context.Background(), hc, zone, 9, UpdatePortShareReq{}); err == nil {
		t.Fatal("expected error for nil Note in UpdatePortShareNote")
	}

	// 5. DeletePortShare
	code, err = DeletePortShare(context.Background(), hc, zone, 9)
	if err != nil || code != http.StatusOK || deletedID != "9" {
		t.Fatalf("DeletePortShare = (%d, %v) deletedID=%q", code, err, deletedID)
	}
	if _, err := DeletePortShare(context.Background(), hc, zone, -1); err == nil {
		t.Fatal("expected error for negative id in DeletePortShare")
	}

	// 6. Strict response size cap (> MaxHomeAPIRespBytes) and item count cap (> MaxPortSharesListItems)
	bigHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", MaxHomeAPIRespBytes+32))),
		}, nil
	})}
	if _, _, err := ListPortShares(context.Background(), bigHC, zone); err == nil {
		t.Fatal("expected size cap error on oversized /api/port-shares response")
	}

	many := make([]PortShareDTO, MaxPortSharesListItems+1)
	manyBytes, _ := json.Marshal(map[string]any{"port_shares": many})
	manyHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(string(manyBytes))),
		}, nil
	})}
	if _, _, err := ListPortShares(context.Background(), manyHC, zone); err == nil {
		t.Fatal("expected item cap error on > MaxPortSharesListItems response")
	}

	// 7. GS-INFO-01: CreatePortShare & UpdatePortShareNote reject empty/zero-value PortShareDTO responses.
	empty2xxHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{}`)),
		}, nil
	})}
	if _, _, err := CreatePortShare(context.Background(), empty2xxHC, zone, CreatePortShareReq{
		Name:     "minecraft",
		Proto:    "tcp",
		Ports:    []uint16{25565},
		DeviceID: 42,
	}); err == nil {
		t.Fatal("GS-INFO-01 VIOLATION: CreatePortShare accepted empty 2xx response with zero-value PortShareDTO")
	}
	if _, _, err := UpdatePortShareNote(context.Background(), empty2xxHC, zone, 9, UpdatePortShareReq{Note: &note}); err == nil {
		t.Fatal("GS-INFO-01 VIOLATION: UpdatePortShareNote accepted empty 2xx response with zero-value PortShareDTO")
	}
}
