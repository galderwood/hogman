package registrar_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// expectedRegistrarConformanceSHA256 pins the LF-normalized SHA-256 of the
// cross-repo Quint conformance fixture generated from formal/registrar/registrar.qnt.
const expectedRegistrarConformanceSHA256 = "402a1075eec10bdad86a3b939708f73c4e43ac6fe03c0573b4cc59010f41272d"

// Conformance JSON schema emitted by formal/registrar/gen_conformance.mjs.
type registrarConformanceFile struct {
	SchemaVersion int                        `json:"schema_version"`
	QuintVersion  string                     `json:"quint_version"`
	ModelFile     string                     `json:"model_file"`
	ModelSHA256   string                     `json:"model_sha256"`
	Constants     registrarConformanceConst  `json:"constants"`
	Traces        []registrarConformanceCase `json:"traces"`
}

type registrarConformanceConst struct {
	MaxMembers         int `json:"max_members"`
	MaxDevices         int `json:"max_devices"`
	OwnerDeviceReserve int `json:"owner_device_reserve"`
	MaxNamesPerMember  int `json:"max_names_per_member"`
	PenCodeMaxUses     int `json:"pen_code_max_uses"`
}

type registrarConformanceCase struct {
	Name  string                     `json:"name"`
	Kind  string                     `json:"kind"`
	Seed  string                     `json:"seed"`
	Steps []registrarConformanceStep `json:"steps"`
}

type registrarConformanceStep struct {
	Index    int                        `json:"index"`
	Input    registrarConformanceInput  `json:"input"`
	Expected registrarConformanceExpect `json:"expected"`
}

type registrarConformanceInput struct {
	Op             string `json:"op"`
	Actor          string `json:"actor"`
	Target         string `json:"target"`
	Role           string `json:"role"`
	ReservedHandle string `json:"reserved_handle"`
	ID             int    `json:"id"`
	RevokeMembers  bool   `json:"revoke_members"`
	DeviceKind     string `json:"device_kind"`
	Name           string `json:"name"`
	AllocateNew    bool   `json:"allocate_new"`
	SetUnlisted    bool   `json:"set_unlisted"`
	Unlisted       bool   `json:"unlisted"`
	SetPenOnly     bool   `json:"set_pen_only"`
	PenOnly        bool   `json:"pen_only"`
}

type registrarConformanceExpect struct {
	Action string                 `json:"action"`
	Result string                 `json:"result"`
	Err    string                 `json:"err"`
	State  registrarExpectedState `json:"state"`
}

type registrarExpectedState struct {
	Members        map[string]registrarExpectedMember `json:"members"`
	Invites        map[string]registrarExpectedInvite `json:"invites"`
	PenCodes       map[string]registrarExpectedPC     `json:"pen_codes"`
	Devices        map[string]registrarExpectedDevice `json:"devices"`
	RelinkCodes    map[string]registrarExpectedRelink `json:"relink_codes"`
	Names          map[string]registrarExpectedName   `json:"names"`
	RetiredPrivate []string                           `json:"retired_private"`
}

type registrarExpectedMember struct {
	Role      string `json:"role"`
	Status    string `json:"status"`
	PenCodeID int    `json:"pen_code_id"`
}

type registrarExpectedInvite struct {
	Minter         string `json:"minter"`
	Role           string `json:"role"`
	ReservedHandle string `json:"reserved_handle"`
	Used           bool   `json:"used"`
	Revoked        bool   `json:"revoked"`
}

type registrarExpectedPC struct {
	Minter        string   `json:"minter"`
	MaxUses       int      `json:"max_uses"`
	UseCount      int      `json:"use_count"`
	Revoked       bool     `json:"revoked"`
	JoinedMembers []string `json:"joined_members"`
}

type registrarExpectedDevice struct {
	OwnerHandle string `json:"owner_handle"`
	Kind        string `json:"kind"`
}

type registrarExpectedRelink struct {
	TargetHandle string `json:"target_handle"`
	Used         bool   `json:"used"`
	Revoked      bool   `json:"revoked"`
}

type registrarExpectedName struct {
	OwnerHandle string `json:"owner_handle"`
	DeviceID    int    `json:"device_id"`
	IsPrivate   bool   `json:"is_private"`
	Unlisted    bool   `json:"unlisted"`
	PenOnly     bool   `json:"pen_only"`
	Retired     bool   `json:"retired"`
}

type deviceKeyRowSnapshot struct {
	ID           int64
	MemberID     int64
	Kind         string
	HSKeyID      string
	Used         bool
	Revoked      bool
	CodeRedeemed bool
	ExpiresAt    int64
	BypassCap    bool
}

type coreFullSnapshot struct {
	State          registrarExpectedState
	OpenDeviceKeys int
	DeviceKeys     []deviceKeyRowSnapshot
}

type conformanceHeadscale struct {
	mu          sync.Mutex
	nextUserID  int
	nextKeyID   int
	nextNodeID  int
	users       map[string]headscale.User
	keysByID    map[string]headscale.PreAuthKey
	keysByValue map[string]headscale.PreAuthKey
	keyUserID   map[string]string
	nodes       []headscale.Node
	policy      string
	srv         *httptest.Server
}

func newConformanceHeadscale(t *testing.T) *conformanceHeadscale {
	t.Helper()
	f := &conformanceHeadscale{
		users:       make(map[string]headscale.User),
		keysByID:    make(map[string]headscale.PreAuthKey),
		keysByValue: make(map[string]headscale.PreAuthKey),
		keyUserID:   make(map[string]string),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		name := r.URL.Query().Get("name")
		var out []headscale.User
		for _, u := range f.users {
			if name == "" || u.Name == name {
				out = append(out, u)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"users": out})
	})
	mux.HandleFunc("POST /api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.nextUserID++
		u := headscale.User{ID: strconv.Itoa(f.nextUserID), Name: in.Name}
		f.users[u.ID] = u
		_ = json.NewEncoder(w).Encode(map[string]any{"user": u})
	})
	mux.HandleFunc("DELETE /api/v1/user/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		id := r.PathValue("id")
		if _, ok := f.users[id]; !ok {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		delete(f.users, id)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /api/v1/preauthkey", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			User       string   `json:"user"`
			ACLTags    []string `json:"aclTags"`
			Expiration string   `json:"expiration"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.nextKeyID++
		id := strconv.Itoa(f.nextKeyID)
		k := headscale.PreAuthKey{
			ID:         id,
			Key:        "hskey-conf-" + id,
			Expiration: in.Expiration,
			ACLTags:    append([]string(nil), in.ACLTags...),
		}
		f.keysByID[id] = k
		f.keysByValue[k.Key] = k
		f.keyUserID[id] = in.User
		_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKey": k})
	})
	mux.HandleFunc("POST /api/v1/preauthkey/expire", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /api/v1/node", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		nodesCopy := append([]headscale.Node(nil), f.nodes...)
		_ = json.NewEncoder(w).Encode(map[string]any{"nodes": nodesCopy})
	})
	mux.HandleFunc("GET /api/v1/node/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, n := range f.nodes {
			if n.ID == id {
				_ = json.NewEncoder(w).Encode(map[string]any{"node": n})
				return
			}
		}
		http.Error(w, "node not found", http.StatusNotFound)
	})
	mux.HandleFunc("DELETE /api/v1/node/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		f.mu.Lock()
		defer f.mu.Unlock()
		kept := f.nodes[:0]
		for _, n := range f.nodes {
			if n.ID != id {
				kept = append(kept, n)
			}
		}
		f.nodes = kept
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /api/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"policy": f.policy})
	})
	mux.HandleFunc("PUT /api/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Policy string `json:"policy"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.policy = in.Policy
		w.WriteHeader(http.StatusOK)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *conformanceHeadscale) addNodeForAuthKey(authKey, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pak, ok := f.keysByValue[authKey]
	if !ok {
		return "", fmt.Errorf("fake headscale: unknown pre-auth key %q", authKey)
	}
	f.nextNodeID++
	nodeID := strconv.Itoa(f.nextNodeID)
	octet3 := (f.nextNodeID / 250) + 1
	octet4 := (f.nextNodeID % 250) + 2
	n := headscale.Node{
		ID:          nodeID,
		Name:        name,
		GivenName:   name,
		IPAddresses: []string{fmt.Sprintf("100.64.%d.%d", octet3, octet4)},
		NodeKey:     key.NewNode().Public().String(),
		MachineKey:  key.NewMachine().Public().String(),
		PreAuthKey:  &headscale.PreAuthKey{ID: pak.ID},
	}
	if len(pak.ACLTags) > 0 {
		n.Tags = append([]string(nil), pak.ACLTags...)
	} else {
		uid := f.keyUserID[pak.ID]
		u, exists := f.users[uid]
		if !exists {
			return "", fmt.Errorf("fake headscale: unknown user %q for pre-auth key %q", uid, pak.ID)
		}
		uCopy := u
		n.User = &uCopy
	}
	f.nodes = append(f.nodes, n)
	return nodeID, nil
}

type coreReplayHarness struct {
	t   *testing.T
	ctx context.Context
	st  *store.Store
	hs  *conformanceHeadscale
	svc *registrar.Service

	consts registrarConformanceConst
	now    time.Time

	nextQInvID  int
	nextQPCID   int
	nextQDevID  int
	nextPrivSeq int

	invQToReal map[int]int64
	invRealToQ map[int64]int
	invTokByQ  map[int]string
	pcQToReal  map[int]int64
	pcRealToQ  map[int64]int
	pcTokByQ   map[int]string
	devQToReal map[int]int64
	devRealToQ map[int64]int
}

func newCoreReplayHarness(t *testing.T, consts registrarConformanceConst) *coreReplayHarness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "registrar.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	hs := newConformanceHeadscale(t)
	hsClient := headscale.New(hs.srv.URL, "conformance-api-key")

	fixedNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return fixedNow }

	hmacKey := make([]byte, registrar.CodeHMACKeyBytes)
	for i := range hmacKey {
		hmacKey[i] = byte(i + 1)
	}

	svc, err := registrar.NewService(registrar.Config{
		Zone:              "conf-1.pens.example.test",
		PublicHost:        "conf-1.gate.example.test",
		CoreIP:            "100.64.0.1",
		InviteTTL:         7 * 24 * time.Hour,
		DeviceKeyTTL:      time.Hour,
		CodeHMACKey:       hmacKey,
		MaxMembers:        consts.MaxMembers,
		MaxDevices:        consts.MaxDevices,
		MaxNamesPerMember: consts.MaxNamesPerMember,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:               clock,
	}, st, hsClient)
	if err != nil {
		_ = st.Close()
		t.Fatalf("registrar.NewService: %v", err)
	}
	t.Cleanup(func() {
		svc.BeginShutdown()
		waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		svc.WaitBackground(waitCtx)
		_ = st.Close()
	})

	h := &coreReplayHarness{
		t:          t,
		ctx:        ctx,
		st:         st,
		hs:         hs,
		svc:        svc,
		consts:     consts,
		now:        fixedNow,
		nextQInvID: 1,
		nextQPCID:  1,
		nextQDevID: 1,
		invQToReal: make(map[int]int64),
		invRealToQ: make(map[int64]int),
		invTokByQ:  make(map[int]string),
		pcQToReal:  make(map[int]int64),
		pcRealToQ:  make(map[int64]int),
		pcTokByQ:   make(map[int]string),
		devQToReal: make(map[int]int64),
		devRealToQ: make(map[int64]int),
	}
	svc.SetPrivateLabelGenerator(func() (string, error) {
		h.nextPrivSeq++
		return fmt.Sprintf("priv%08d", h.nextPrivSeq), nil
	})
	return h
}

func (h *coreReplayHarness) resolveActor(handle string) registrar.Actor {
	m, err := h.st.MemberByHandle(handle)
	if err != nil {
		return registrar.Actor{
			Member: &store.Member{
				ID:     999999,
				Handle: handle,
				Role:   "member",
				Status: "active",
			},
		}
	}
	return registrar.Actor{Member: m}
}

func (h *coreReplayHarness) enrollAuthKeyNode(authKey, name string) (int, error) {
	hsNodeID, err := h.hs.addNodeForAuthKey(authKey, name)
	if err != nil {
		return 0, err
	}
	if err := h.svc.Sync(h.ctx); err != nil {
		return 0, fmt.Errorf("sync after adding node %s: %w", hsNodeID, err)
	}
	dev, err := h.st.DeviceByHSNodeID(hsNodeID)
	if err != nil {
		return 0, fmt.Errorf("device %s not enrolled after Sync: %w", hsNodeID, err)
	}
	qID := h.nextQDevID
	h.nextQDevID++
	h.devQToReal[qID] = dev.ID
	h.devRealToQ[dev.ID] = qID
	return qID, nil
}

func (h *coreReplayHarness) step(inp registrarConformanceInput) error {
	switch inp.Op {
	case "init":
		alice, err := h.svc.AddMember(h.ctx, registrar.Actor{CLI: true}, "alice", "owner")
		if err != nil {
			return err
		}
		k, err := h.svc.IssueDeviceKeyRecord(h.ctx, registrar.Actor{Member: alice}, "alice", "personal", registrar.DeviceKeyOptions{})
		if err != nil {
			return err
		}
		_, err = h.enrollAuthKeyNode(k.Key, "alice-dev-1")
		return err

	case "create_invite":
		if inp.ReservedHandle != "" {
			h.t.Fatalf("unexpected hosted-only create_invite with reserved_handle=%q in core replay", inp.ReservedHandle)
		}
		act := h.resolveActor(inp.Actor)
		inv, err := h.svc.MintInvite(act, inp.Role, "", time.Hour)
		if err != nil {
			return err
		}
		qID := h.nextQInvID
		h.nextQInvID++
		h.invQToReal[qID] = inv.ID
		h.invRealToQ[inv.ID] = qID
		h.invTokByQ[qID] = inv.Token
		return nil

	case "redeem_invite":
		tok := h.invTokByQ[inp.ID]
		if tok == "" {
			tok = registrar.OneTimeCodeTokenPrefix + "000000000000"
		}
		enr, err := h.svc.RedeemWithPurpose(h.ctx, tok, inp.Target, "personal")
		if err != nil {
			return err
		}
		_, err = h.enrollAuthKeyNode(enr.AuthKey, inp.Target+"-inv-dev")
		return err

	case "create_pencode":
		act := h.resolveActor(inp.Actor)
		view, err := h.svc.OpenPenCode(act, 24*time.Hour, h.consts.PenCodeMaxUses)
		if err != nil {
			return err
		}
		qID := h.nextQPCID
		h.nextQPCID++
		h.pcQToReal[qID] = view.ID
		h.pcRealToQ[view.ID] = qID
		h.pcTokByQ[qID] = registrar.PenCodeTokenPrefix + view.Code
		return nil

	case "redeem_pencode":
		tok := h.pcTokByQ[inp.ID]
		if tok == "" {
			tok = registrar.PenCodeTokenPrefix + "000000000000"
		}
		enr, err := h.svc.RedeemWithPurpose(h.ctx, tok, inp.Target, "personal")
		if err != nil {
			return err
		}
		_, err = h.enrollAuthKeyNode(enr.AuthKey, inp.Target+"-pc-dev")
		return err

	case "revoke_pencode":
		act := h.resolveActor(inp.Actor)
		if !inp.RevokeMembers {
			return h.svc.ClosePenCode(act)
		}
		realID := h.pcQToReal[inp.ID]
		if realID == 0 {
			realID = 999999
		}
		_, err := h.svc.RevokePenCodeMembers(h.ctx, act, realID)
		return err

	case "set_role":
		act := h.resolveActor(inp.Actor)
		return h.svc.SetRole(h.ctx, act, inp.Target, inp.Role)

	case "suspend_member":
		act := h.resolveActor(inp.Actor)
		return h.svc.Suspend(h.ctx, act, inp.Target, "conformance")

	case "unsuspend_member":
		act := h.resolveActor(inp.Actor)
		return h.svc.Resume(h.ctx, act, inp.Target)

	case "kick_member":
		act := h.resolveActor(inp.Actor)
		_, err := h.svc.Kick(h.ctx, act, inp.Target, "conformance")
		return err

	case "mint_device":
		act := h.resolveActor(inp.Actor)
		issued, err := h.svc.IssueDeviceCodeRecord(h.ctx, act, inp.Target, inp.DeviceKind, registrar.DeviceKeyOptions{})
		if err != nil {
			return err
		}
		purpose := "personal"
		if inp.DeviceKind == "server" {
			purpose = "share"
		}
		enr, err := h.svc.RedeemWithPurpose(h.ctx, registrar.OneTimeCodeTokenPrefix+issued.Code, "", purpose)
		if err != nil {
			return err
		}
		_, err = h.enrollAuthKeyNode(enr.AuthKey, fmt.Sprintf("%s-%s-%d", inp.Target, inp.DeviceKind, h.nextQDevID))
		return err

	case "delete_device":
		act := h.resolveActor(inp.Actor)
		realID := h.devQToReal[inp.ID]
		if realID == 0 {
			realID = 999999
		}
		return h.svc.RemoveDevice(h.ctx, act, realID)

	case "claim_chosen":
		act := h.resolveActor(inp.Actor)
		realDevID := h.devQToReal[inp.ID]
		if realDevID == 0 {
			realDevID = 999999
		}
		opts := buildCoreNameClaimOpts(inp)
		_, _, err := h.svc.Claim(act, inp.Target, inp.Name, realDevID, nil, opts)
		return err

	case "claim_private":
		act := h.resolveActor(inp.Actor)
		realDevID := h.devQToReal[inp.ID]
		var dev *store.Device
		if realDevID > 0 {
			if d, derr := h.st.DeviceByID(realDevID); derr == nil && d.RemovedAt == nil {
				dev = d
			}
		}
		opts := buildCoreNameClaimOpts(inp)
		_, _, err := h.svc.ServerClaimPrivate(act, dev, nil, opts)
		return err

	case "release_name":
		act := h.resolveActor(inp.Actor)
		return h.svc.Release(act, inp.Name)

	default:
		h.t.Fatalf("unexpected or unsupported conformance op %q in core replay", inp.Op)
		return nil
	}
}

func buildCoreNameClaimOpts(inp registrarConformanceInput) registrar.NameClaimOptions {
	opts := registrar.NameClaimOptions{AllocateNew: inp.AllocateNew}
	if inp.SetUnlisted {
		v := inp.Unlisted
		opts.Unlisted = &v
	}
	if inp.SetPenOnly {
		v := inp.PenOnly
		opts.PenOnly = &v
	}
	return opts
}

func (h *coreReplayHarness) snapshotState() coreFullSnapshot {
	h.t.Helper()
	db := h.st.DB()
	out := registrarExpectedState{
		Members:        make(map[string]registrarExpectedMember),
		Invites:        make(map[string]registrarExpectedInvite),
		PenCodes:       make(map[string]registrarExpectedPC),
		Devices:        make(map[string]registrarExpectedDevice),
		RelinkCodes:    make(map[string]registrarExpectedRelink),
		Names:          make(map[string]registrarExpectedName),
		RetiredPrivate: []string{},
	}

	// 1. Members.
	mRows, err := db.QueryContext(h.ctx, `SELECT handle, role, status, pen_code_id FROM members`)
	if err != nil {
		h.t.Fatalf("query members: %v", err)
	}
	joinedByPC := make(map[int][]string)
	for mRows.Next() {
		var handle, role, status string
		var pcRealID sql.NullInt64
		if err := mRows.Scan(&handle, &role, &status, &pcRealID); err != nil {
			mRows.Close()
			h.t.Fatalf("scan member: %v", err)
		}
		qPCID := 0
		if pcRealID.Valid {
			var ok bool
			qPCID, ok = h.pcRealToQ[pcRealID.Int64]
			if !ok {
				mRows.Close()
				h.t.Fatalf("member %q references unmapped pen_code_id %d", handle, pcRealID.Int64)
			}
			joinedByPC[qPCID] = append(joinedByPC[qPCID], handle)
		}
		out.Members[handle] = registrarExpectedMember{
			Role:      role,
			Status:    status,
			PenCodeID: qPCID,
		}
	}
	mRows.Close()
	if err := mRows.Err(); err != nil {
		h.t.Fatalf("members rows err: %v", err)
	}

	// 2. Invites.
	iRows, err := db.QueryContext(h.ctx, `
		SELECT i.id, COALESCE(m.handle, ''), i.role, i.redeemed_at, i.revoked_at
		FROM invites i
		LEFT JOIN members m ON m.id = i.minted_by`)
	if err != nil {
		h.t.Fatalf("query invites: %v", err)
	}
	for iRows.Next() {
		var realID int64
		var minter, role string
		var redeemedAt, revokedAt sql.NullInt64
		if err := iRows.Scan(&realID, &minter, &role, &redeemedAt, &revokedAt); err != nil {
			iRows.Close()
			h.t.Fatalf("scan invite: %v", err)
		}
		qID, ok := h.invRealToQ[realID]
		if !ok {
			iRows.Close()
			h.t.Fatalf("unmapped invite row id=%d", realID)
		}
		out.Invites[strconv.Itoa(qID)] = registrarExpectedInvite{
			Minter:         minter,
			Role:           role,
			ReservedHandle: "",
			Used:           redeemedAt.Valid,
			Revoked:        revokedAt.Valid,
		}
	}
	iRows.Close()
	if err := iRows.Err(); err != nil {
		h.t.Fatalf("invites rows err: %v", err)
	}

	// 3. Pen codes.
	pRows, err := db.QueryContext(h.ctx, `
		SELECT pc.id, COALESCE(m.handle, ''), pc.max_uses, pc.use_count, pc.closed_at
		FROM pen_codes pc
		LEFT JOIN members m ON m.id = pc.created_by`)
	if err != nil {
		h.t.Fatalf("query pen_codes: %v", err)
	}
	for pRows.Next() {
		var realID int64
		var minter string
		var maxUses, useCount int
		var closedAt sql.NullInt64
		if err := pRows.Scan(&realID, &minter, &maxUses, &useCount, &closedAt); err != nil {
			pRows.Close()
			h.t.Fatalf("scan pen_code: %v", err)
		}
		qID, ok := h.pcRealToQ[realID]
		if !ok {
			pRows.Close()
			h.t.Fatalf("unmapped pen_code row id=%d", realID)
		}
		joined := joinedByPC[qID]
		if joined == nil {
			joined = []string{}
		}
		sort.Strings(joined)
		out.PenCodes[strconv.Itoa(qID)] = registrarExpectedPC{
			Minter:        minter,
			MaxUses:       maxUses,
			UseCount:      useCount,
			Revoked:       closedAt.Valid,
			JoinedMembers: joined,
		}
	}
	pRows.Close()
	if err := pRows.Err(); err != nil {
		h.t.Fatalf("pen_codes rows err: %v", err)
	}

	// 4. Live devices + device_keys ledger (open & historical).
	devs, err := h.st.LiveDevices()
	if err != nil {
		h.t.Fatalf("LiveDevices: %v", err)
	}
	for _, d := range devs {
		qID, ok := h.devRealToQ[d.ID]
		if !ok {
			h.t.Fatalf("unmapped live device id=%d (%s/%s)", d.ID, d.Member, d.Name)
		}
		out.Devices[strconv.Itoa(qID)] = registrarExpectedDevice{
			OwnerHandle: d.Member,
			Kind:        d.Kind,
		}
	}

	_, openKeys, err := h.st.CountDeviceSlots()
	if err != nil {
		h.t.Fatalf("CountDeviceSlots: %v", err)
	}

	dkRows, err := db.QueryContext(h.ctx, `
		SELECT id, member_id, kind, hs_key_id, used_at, revoked_at, code_redeemed_at, expires_at, bypass_cap
		FROM device_keys
		ORDER BY id`)
	if err != nil {
		h.t.Fatalf("query device_keys: %v", err)
	}
	var dkSnap []deviceKeyRowSnapshot
	for dkRows.Next() {
		var r deviceKeyRowSnapshot
		var usedAt, revokedAt, codeRedeemedAt sql.NullInt64
		var bypass int
		if err := dkRows.Scan(&r.ID, &r.MemberID, &r.Kind, &r.HSKeyID, &usedAt, &revokedAt, &codeRedeemedAt, &r.ExpiresAt, &bypass); err != nil {
			dkRows.Close()
			h.t.Fatalf("scan device_key: %v", err)
		}
		r.Used = usedAt.Valid
		r.Revoked = revokedAt.Valid
		r.CodeRedeemed = codeRedeemedAt.Valid
		r.BypassCap = bypass != 0
		dkSnap = append(dkSnap, r)
	}
	dkRows.Close()
	if err := dkRows.Err(); err != nil {
		h.t.Fatalf("device_keys rows err: %v", err)
	}

	// 5. Names & retired_private projection.
	ns, err := h.st.Names()
	if err != nil {
		h.t.Fatalf("Names: %v", err)
	}
	for _, n := range ns {
		qDevID := 0
		if n.DeviceID != nil {
			var ok bool
			qDevID, ok = h.devRealToQ[*n.DeviceID]
			if !ok {
				h.t.Fatalf("name %q references unmapped device_id %d", n.Name, *n.DeviceID)
			}
		}
		retired := n.RetiredAt != nil
		out.Names[n.Name] = registrarExpectedName{
			OwnerHandle: n.Member,
			DeviceID:    qDevID,
			IsPrivate:   n.Private,
			Unlisted:    n.Unlisted,
			PenOnly:     n.PenOnly,
			Retired:     retired,
		}
		if n.Private && retired {
			out.RetiredPrivate = append(out.RetiredPrivate, n.Name)
		}
	}
	sort.Strings(out.RetiredPrivate)

	return coreFullSnapshot{
		State:          out,
		OpenDeviceKeys: openKeys,
		DeviceKeys:     dkSnap,
	}
}

func usesHostedOnlyFeature(tr registrarConformanceCase) bool {
	for _, st := range tr.Steps {
		if st.Input.Op == "issue_relink" || st.Input.Op == "redeem_relink" || st.Input.ReservedHandle != "" {
			return true
		}
	}
	return false
}

func assertCoreRegistrarOutcome(t *testing.T, traceName string, st registrarConformanceStep, gotErr error) {
	t.Helper()
	switch st.Expected.Result {
	case "ok":
		if gotErr != nil {
			t.Fatalf("%s step %d (%s/%s): unexpected error %v, want nil",
				traceName, st.Index, st.Input.Op, st.Expected.Action, gotErr)
		}
		if st.Expected.Err != "" {
			t.Fatalf("%s step %d: result=ok has non-empty expected err %q", traceName, st.Index, st.Expected.Err)
		}
	case "err":
		if gotErr == nil {
			t.Fatalf("%s step %d (%s/%s): got nil error, want %q",
				traceName, st.Index, st.Input.Op, st.Expected.Action, st.Expected.Err)
		}
		var de *registrar.Error
		if !errors.As(gotErr, &de) {
			t.Fatalf("%s step %d (%s/%s): error %T (%v) is not *registrar.Error (want %q)",
				traceName, st.Index, st.Input.Op, st.Expected.Action, gotErr, gotErr, st.Expected.Err)
		}
		switch st.Expected.Err {
		case "invalid":
			if de.Kind != registrar.KindInvalid {
				t.Fatalf("%s step %d (%s/%s): got Kind=%v (%+v), want KindInvalid",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de.Kind, de)
			}
		case "forbidden":
			if de.Kind != registrar.KindForbidden {
				t.Fatalf("%s step %d (%s/%s): got Kind=%v (%+v), want KindForbidden",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de.Kind, de)
			}
		case "not_found":
			if de.Kind != registrar.KindNotFound {
				t.Fatalf("%s step %d (%s/%s): got Kind=%v (%+v), want KindNotFound",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de.Kind, de)
			}
		case "conflict":
			if de.Kind != registrar.KindConflict {
				t.Fatalf("%s step %d (%s/%s): got Kind=%v (%+v), want KindConflict",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de.Kind, de)
			}
		case "last_owner":
			if de.Kind != registrar.KindConflict || !strings.Contains(de.Msg, "only active owner") {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindConflict containing 'only active owner'",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		case "member_cap":
			if de.Kind != registrar.KindConflict || !strings.Contains(de.Msg, "member limit") {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindConflict containing 'member limit'",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		case "device_cap":
			if de.Kind != registrar.KindConflict || !strings.Contains(de.Msg, "device limit") {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindConflict containing 'device limit'",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		case "name_cap":
			if de.Kind != registrar.KindConflict || !strings.Contains(de.Msg, "too many names") {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindConflict containing 'too many names'",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		case "handle_taken":
			if de.Kind != registrar.KindConflict || de.Code != "handle_taken" {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindConflict code=handle_taken",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		case "network_full":
			if de.Kind != registrar.KindConflict || de.Code != "network_full" {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindConflict code=network_full",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		case "invalid_token":
			if de.Kind != registrar.KindForbidden || de.Code != registrar.InvalidTokenErrorCode || !de.InvalidToken {
				t.Fatalf("%s step %d (%s/%s): got %+v, want KindForbidden invalid_token",
					traceName, st.Index, st.Input.Op, st.Expected.Action, de)
			}
		default:
			t.Fatalf("%s step %d: unmapped Quint error code %q (Go returned %+v)",
				traceName, st.Index, st.Expected.Err, de)
		}
	default:
		t.Fatalf("%s step %d: unknown expected.result %q", traceName, st.Index, st.Expected.Result)
	}
}

func assertCoreRegistrarStateEqual(t *testing.T, traceName string, st registrarConformanceStep, got coreFullSnapshot) {
	t.Helper()
	want := st.Expected.State
	if want.RetiredPrivate == nil {
		want.RetiredPrivate = []string{}
	}
	if len(want.RelinkCodes) != 0 {
		t.Fatalf("%s step %d: core-shared trace unexpectedly expects non-empty relink_codes %+v",
			traceName, st.Index, want.RelinkCodes)
	}
	if got.OpenDeviceKeys != 0 {
		t.Fatalf("%s step %d (%s/%s): leaked %d open device keys after step (want 0)",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.OpenDeviceKeys)
	}
	if !reflect.DeepEqual(got.State.Members, want.Members) {
		t.Fatalf("%s step %d (%s/%s): Members mismatch\ngot:  %+v\nwant: %+v",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.State.Members, want.Members)
	}
	if !reflect.DeepEqual(got.State.Invites, want.Invites) {
		t.Fatalf("%s step %d (%s/%s): Invites mismatch\ngot:  %+v\nwant: %+v",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.State.Invites, want.Invites)
	}
	if !reflect.DeepEqual(got.State.PenCodes, want.PenCodes) {
		t.Fatalf("%s step %d (%s/%s): PenCodes mismatch\ngot:  %+v\nwant: %+v",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.State.PenCodes, want.PenCodes)
	}
	if !reflect.DeepEqual(got.State.Devices, want.Devices) {
		t.Fatalf("%s step %d (%s/%s): Devices mismatch\ngot:  %+v\nwant: %+v",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.State.Devices, want.Devices)
	}
	if !reflect.DeepEqual(got.State.Names, want.Names) {
		t.Fatalf("%s step %d (%s/%s): Names mismatch\ngot:  %+v\nwant: %+v",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.State.Names, want.Names)
	}
	if !slices.Equal(got.State.RetiredPrivate, want.RetiredPrivate) {
		t.Fatalf("%s step %d (%s/%s): RetiredPrivate mismatch\ngot:  %v\nwant: %v",
			traceName, st.Index, st.Input.Op, st.Expected.Action, got.State.RetiredPrivate, want.RetiredPrivate)
	}
}

func TestQuintRegistrarConformanceReplay(t *testing.T) {
	t.Parallel()

	fixturePath := filepath.Join("testdata", "registrar_conformance.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read conformance fixture %s: %v", fixturePath, err)
	}
	normRaw := []byte(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	sum := sha256.Sum256(normRaw)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != expectedRegistrarConformanceSHA256 {
		t.Fatalf("fixture %s SHA-256=%s != pinned %s",
			fixturePath, gotSHA, expectedRegistrarConformanceSHA256)
	}

	var cf registrarConformanceFile
	if err := json.Unmarshal(normRaw, &cf); err != nil {
		t.Fatalf("unmarshal %s: %v", fixturePath, err)
	}
	if cf.SchemaVersion != 1 {
		t.Fatalf("unexpected schema_version=%d, want 1", cf.SchemaVersion)
	}
	if cf.ModelFile != "formal/registrar/registrar.qnt" {
		t.Fatalf("unexpected model_file=%q", cf.ModelFile)
	}
	if len(cf.ModelSHA256) != 64 {
		t.Fatalf("unexpected model_sha256=%q", cf.ModelSHA256)
	}
	if cf.Constants.OwnerDeviceReserve != registrar.OwnerDeviceReserve {
		t.Fatalf("fixture owner_device_reserve=%d, want registrar.OwnerDeviceReserve=%d",
			cf.Constants.OwnerDeviceReserve, registrar.OwnerDeviceReserve)
	}
	if len(cf.Traces) != 19 {
		t.Fatalf("expected exactly 19 conformance traces, got %d", len(cf.Traces))
	}

	seenOps := make(map[string]int)
	seenActions := make(map[string]int)
	seenErrs := make(map[string]int)
	seenNames := make(map[string]bool)
	replayedScenarios := 0
	replayedRandomCore := 0
	hostedScenarios := 0
	hostedRandomFull := 0
	replayedSteps := 0

	for _, tr := range cf.Traces {
		if seenNames[tr.Name] {
			t.Fatalf("duplicate trace name %q in conformance fixture", tr.Name)
		}
		seenNames[tr.Name] = true
		if len(tr.Steps) < 2 {
			t.Fatalf("trace %q has %d steps, want >= 2", tr.Name, len(tr.Steps))
		}
		switch tr.Kind {
		case "scenario":
		case "random_walk", "random_walk_core":
			if len(tr.Steps) != 31 {
				t.Fatalf("%s trace %q has %d steps, want 31 (init + 30 steps)", tr.Kind, tr.Name, len(tr.Steps))
			}
		default:
			t.Fatalf("trace %q has unknown kind %q", tr.Name, tr.Kind)
		}
		for i, st := range tr.Steps {
			if st.Index != i {
				t.Fatalf("%s step %d: non-contiguous index %d, want %d", tr.Name, i, st.Index, i)
			}
			if (i == 0) != (st.Input.Op == "init") {
				t.Fatalf("%s step %d: op=%q violates init-at-index-0 invariant", tr.Name, i, st.Input.Op)
			}
		}

		hosted := usesHostedOnlyFeature(tr)
		if tr.Kind == "random_walk_core" && hosted {
			t.Fatalf("random_walk_core trace %q unexpectedly contains hosted-only transitions", tr.Name)
		}
		if hosted {
			switch tr.Kind {
			case "scenario":
				hostedScenarios++
			case "random_walk":
				hostedRandomFull++
			default:
				t.Fatalf("unexpected hosted trace %q of kind %q", tr.Name, tr.Kind)
			}
			continue
		}

		switch tr.Kind {
		case "scenario":
			replayedScenarios++
		case "random_walk_core":
			replayedRandomCore++
		default:
			t.Fatalf("unexpected core-shared trace %q of kind %q", tr.Name, tr.Kind)
		}

		h := newCoreReplayHarness(t, cf.Constants)
		for i, st := range tr.Steps {
			replayedSteps++
			seenOps[st.Input.Op]++
			seenActions[st.Expected.Action]++
			if st.Expected.Err != "" {
				seenErrs[st.Expected.Err]++
			}

			var before coreFullSnapshot
			if i > 0 {
				before = h.snapshotState()
			}

			gotErr := h.step(st.Input)
			assertCoreRegistrarOutcome(t, tr.Name, st, gotErr)

			after := h.snapshotState()
			if st.Expected.Result == "err" && !reflect.DeepEqual(after, before) {
				t.Fatalf("%s step %d (%s/%s): rejected operation mutated SQLite state!\nbefore=%+v\nafter=%+v",
					tr.Name, i, st.Input.Op, st.Expected.Action, before, after)
			}
			assertCoreRegistrarStateEqual(t, tr.Name, st, after)
		}
	}

	// Fail-closed exact trace classification & step coverage assertions.
	if replayedScenarios != 7 || replayedRandomCore != 3 {
		t.Fatalf("unexpected replayed core-shared trace counts: scenarios=%d random_walk_core=%d, want 7 and 3",
			replayedScenarios, replayedRandomCore)
	}
	if hostedScenarios != 5 || hostedRandomFull != 4 {
		t.Fatalf("unexpected hosted-only trace counts: scenarios=%d random_walk=%d, want 5 and 4",
			hostedScenarios, hostedRandomFull)
	}
	if replayedSteps < 200 {
		t.Fatalf("unexpectedly low replayed core step count: %d (want >= 200)", replayedSteps)
	}

	requiredCoreOps := []string{
		"init",
		"create_invite",
		"redeem_invite",
		"create_pencode",
		"redeem_pencode",
		"revoke_pencode",
		"set_role",
		"suspend_member",
		"unsuspend_member",
		"kick_member",
		"mint_device",
		"delete_device",
		"claim_chosen",
		"claim_private",
		"release_name",
	}
	for _, op := range requiredCoreOps {
		if seenOps[op] == 0 {
			t.Fatalf("core conformance replay did not exercise required op %q", op)
		}
	}

	requiredCoreActions := []string{
		"create_invite_ok",
		"create_invite_invalid_role",
		"create_invite_member_cap",
		"create_invite_admin_owner_only",
		"create_invite_member_forbidden",
		"redeem_invite_ok",
		"redeem_invite_member_cap",
		"redeem_invite_device_cap",
		"redeem_invite_handle_taken",
		"create_pencode_ok",
		"create_pencode_forbidden",
		"create_pencode_member_cap",
		"create_pencode_device_cap",
		"redeem_pencode_ok",
		"redeem_pencode_invalid_token",
		"redeem_pencode_handle_taken",
		"close_pencode_ok",
		"revoke_pencode_members_ok",
		"revoke_pencode_not_found",
		"set_role_ok",
		"set_role_last_owner",
		"set_role_forbidden",
		"suspend_ok",
		"suspend_forbidden",
		"resume_ok",
		"kick_ok",
		"kick_forbidden",
		"mint_device_ok",
		"mint_device_cap",
		"mint_device_other_personal_forbidden",
		"delete_device_ok",
		"delete_device_forbidden",
		"claim_chosen_ok",
		"claim_chosen_restricted_rejected",
		"claim_chosen_unlisted_takeover_rejected",
		"claim_chosen_pen_only_immutable",
		"claim_chosen_retired",
		"claim_chosen_belongs_to_other",
		"claim_private_new_ok",
		"claim_private_idempotent_ok",
		"claim_private_needs_new",
		"claim_private_name_cap",
		"release_chosen_ok",
		"release_private_ok",
		"release_name_already_retired",
	}
	for _, act := range requiredCoreActions {
		if seenActions[act] == 0 {
			t.Fatalf("core conformance replay did not exercise required action %q", act)
		}
	}

	requiredCoreErrs := []string{
		"invalid",
		"forbidden",
		"not_found",
		"conflict",
		"last_owner",
		"member_cap",
		"device_cap",
		"name_cap",
		"handle_taken",
		"network_full",
		"invalid_token",
	}
	for _, errCode := range requiredCoreErrs {
		if seenErrs[errCode] == 0 {
			t.Fatalf("core conformance replay did not exercise required error code %q", errCode)
		}
	}
}

func TestCoreMinterSuspendResumeDemotionAndKickCascade(t *testing.T) {
	t.Parallel()
	consts := registrarConformanceConst{
		MaxMembers:         4,
		MaxDevices:         6,
		OwnerDeviceReserve: registrar.OwnerDeviceReserve,
		MaxNamesPerMember:  2,
		PenCodeMaxUses:     3,
	}
	h := newCoreReplayHarness(t, consts)
	mustOK := func(label string, inp registrarConformanceInput) {
		t.Helper()
		if err := h.step(inp); err != nil {
			t.Fatalf("%s: unexpected error %v", label, err)
		}
	}
	mustErr := func(label string, inp registrarConformanceInput, wantErr string) {
		t.Helper()
		before := h.snapshotState()
		err := h.step(inp)
		assertCoreRegistrarOutcome(t, "TestCoreMinterCascade", registrarConformanceStep{
			Index: 1,
			Input: inp,
			Expected: registrarConformanceExpect{
				Action: label,
				Result: "err",
				Err:    wantErr,
			},
		}, err)
		after := h.snapshotState()
		if !reflect.DeepEqual(after, before) {
			t.Fatalf("%s: rejected step mutated SQLite state!\nbefore=%+v\nafter=%+v", label, before, after)
		}
	}

	// Setup: alice (owner) invites bob (admin); bob mints invite#2 and pen_code#1.
	mustOK("init", registrarConformanceInput{Op: "init"})
	mustOK("invite bob", registrarConformanceInput{Op: "create_invite", Actor: "alice", Role: "admin"})
	mustOK("redeem bob", registrarConformanceInput{Op: "redeem_invite", ID: 1, Target: "bob"})
	mustOK("bob invite#2", registrarConformanceInput{Op: "create_invite", Actor: "bob", Role: "member"})
	mustOK("bob pencode#1", registrarConformanceInput{Op: "create_pencode", Actor: "bob"})

	// Suspend bob: pen_code#1 closes immediately; invite#2 fails with invalid_token while suspended.
	mustOK("suspend bob", registrarConformanceInput{Op: "suspend_member", Actor: "alice", Target: "bob"})
	mustErr("redeem invite#2 while minter suspended", registrarConformanceInput{Op: "redeem_invite", ID: 2, Target: "carol"}, "invalid_token")
	mustErr("redeem pencode#1 while minter suspended", registrarConformanceInput{Op: "redeem_pencode", ID: 1, Target: "carol"}, "invalid_token")
	mustErr("suspended bob cannot mint invite", registrarConformanceInput{Op: "create_invite", Actor: "bob", Role: "member"}, "forbidden")

	// Resume bob: pencode#1 stays closed permanently, while invite#2 becomes redeemable again.
	mustOK("resume bob", registrarConformanceInput{Op: "unsuspend_member", Actor: "alice", Target: "bob"})
	mustErr("pencode#1 stays closed after resume", registrarConformanceInput{Op: "redeem_pencode", ID: 1, Target: "carol"}, "invalid_token")
	mustOK("invite#2 succeeds after resume", registrarConformanceInput{Op: "redeem_invite", ID: 2, Target: "carol"})

	// Demote bob admin -> member: revokes bob's open invite#3 and closes bob's open pencode#2 permanently
	// even if bob is later re-promoted to admin.
	mustOK("bob invite#3", registrarConformanceInput{Op: "create_invite", Actor: "bob", Role: "member"})
	mustOK("bob pencode#2", registrarConformanceInput{Op: "create_pencode", Actor: "bob"})
	mustOK("demote bob to member", registrarConformanceInput{Op: "set_role", Actor: "alice", Target: "bob", Role: "member"})
	mustErr("invite#3 revoked on demotion", registrarConformanceInput{Op: "redeem_invite", ID: 3, Target: "dave"}, "invalid_token")
	mustErr("pencode#2 closed on demotion", registrarConformanceInput{Op: "redeem_pencode", ID: 2, Target: "dave"}, "invalid_token")
	mustOK("re-promote bob to admin", registrarConformanceInput{Op: "set_role", Actor: "alice", Target: "bob", Role: "admin"})
	mustErr("invite#3 stays revoked after re-promote", registrarConformanceInput{Op: "redeem_invite", ID: 3, Target: "dave"}, "invalid_token")
	mustErr("pencode#2 stays closed after re-promote", registrarConformanceInput{Op: "redeem_pencode", ID: 2, Target: "dave"}, "invalid_token")

	// Kick bob: revokes bob's open invite#4 and closes bob's open pencode#3.
	mustOK("bob invite#4", registrarConformanceInput{Op: "create_invite", Actor: "bob", Role: "member"})
	mustOK("bob pencode#3", registrarConformanceInput{Op: "create_pencode", Actor: "bob"})
	mustOK("kick bob", registrarConformanceInput{Op: "kick_member", Actor: "alice", Target: "bob"})
	mustErr("invite#4 revoked on kick", registrarConformanceInput{Op: "redeem_invite", ID: 4, Target: "dave"}, "invalid_token")
	mustErr("pencode#3 closed on kick", registrarConformanceInput{Op: "redeem_pencode", ID: 3, Target: "dave"}, "invalid_token")
}
