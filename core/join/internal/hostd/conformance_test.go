package hostd_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/hostd"
)

// Conformance JSON schema emitted by formal/connect/gen_conformance.mjs.
type connectConformanceFile struct {
	SchemaVersion int                      `json:"schema_version"`
	QuintVersion  string                   `json:"quint_version"`
	ModelFile     string                   `json:"model_file"`
	ModelSHA256   string                   `json:"model_sha256"`
	Traces        []connectConformanceCase `json:"traces"`
}

type connectConformanceCase struct {
	Name  string                   `json:"name"`
	Kind  string                   `json:"kind"`
	Seed  string                   `json:"seed"`
	Steps []connectConformanceStep `json:"steps"`
}

type connectConformanceStep struct {
	Index    int                      `json:"index"`
	Input    connectConformanceInput  `json:"input"`
	Expected connectConformanceExpect `json:"expected"`
}

type connectConformanceInput struct {
	Op             string `json:"op"`
	Zone           string `json:"zone"`
	PenLocked      bool   `json:"pen_locked"`
	OwnerMemberUID string `json:"owner_member_uid"`
	ConsoleFQDN    string `json:"console_fqdn"`
	NoConsole      bool   `json:"no_console"`
	FQDN           string `json:"fqdn"`
	Remote         bool   `json:"remote"`
}

type connectConformanceExpect struct {
	Action     string                        `json:"action"`
	Result     string                        `json:"result"`
	Err        string                        `json:"err"`
	PrimaryPen string                        `json:"primary_pen"`
	Pens       map[string]connectExpectedPen `json:"pens"`
}

type connectExpectedPen struct {
	Zone           string   `json:"zone"`
	Primary        bool     `json:"primary"`
	PenLocked      bool     `json:"pen_locked"`
	OwnerMemberUID string   `json:"owner_member_uid"`
	ConsoleFQDN    string   `json:"console_fqdn"`
	ConsoleEnabled bool     `json:"console_enabled"`
	Shares         []string `json:"shares"`
}

var quintErrToSentinel = map[string]error{
	"invalid_zone":                    hostd.ErrInvalidZone,
	"pen_already_connected":           hostd.ErrPenAlreadyConnected,
	"pen_not_found":                   hostd.ErrPenNotFound,
	"secondary_cannot_expose_console": hostd.ErrSecondaryCannotExposeConsole,
	"pen_lock_required_for_console":   hostd.ErrPenLockRequiredForConsole,
	"owner_member_uid_required":       hostd.ErrOwnerMemberUIDRequired,
	"invalid_console_fqdn":            hostd.ErrInvalidConsoleFQDN,
	"invalid_share_fqdn":              hostd.ErrInvalidShareFQDN,
	"share_already_exists":            hostd.ErrShareAlreadyExists,
	"console_self_lockout":            hostd.ErrCannotStopConsoleRoute,
	"share_not_found":                 hostd.ErrShareNotFound,
}

func TestQuintConnectConformanceReplay(t *testing.T) {
	t.Parallel()

	fixturePath := filepath.Join("testdata", "connect_conformance.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read conformance fixture %s: %v", fixturePath, err)
	}
	var cf connectConformanceFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		t.Fatalf("unmarshal %s: %v", fixturePath, err)
	}
	if cf.SchemaVersion != 1 {
		t.Fatalf("unexpected schema_version=%d, want 1", cf.SchemaVersion)
	}
	if cf.ModelFile != "formal/connect/connect.qnt" {
		t.Fatalf("unexpected model_file=%q", cf.ModelFile)
	}
	if len(cf.ModelSHA256) != 64 {
		t.Fatalf("unexpected model_sha256=%q", cf.ModelSHA256)
	}
	if len(cf.Traces) < 12 {
		t.Fatalf("expected at least 12 conformance traces, got %d", len(cf.Traces))
	}

	seenOps := make(map[string]int)
	seenActions := make(map[string]int)
	seenErrs := make(map[string]int)
	seenKinds := make(map[string]int)
	seenNames := make(map[string]bool)
	var sawRemoteSelfLockout, sawLocalSelfLockout bool
	var sawEmptyStopShareFQDN, sawEmptyAddShareFQDN bool
	totalSteps := 0

	for _, tr := range cf.Traces {
		if seenNames[tr.Name] {
			t.Fatalf("duplicate trace name %q in conformance fixture", tr.Name)
		}
		seenNames[tr.Name] = true
		seenKinds[tr.Kind]++
		if len(tr.Steps) < 2 {
			t.Fatalf("trace %q has %d steps, want >= 2", tr.Name, len(tr.Steps))
		}
		switch tr.Kind {
		case "scenario":
		case "random_walk":
			if len(tr.Steps) != 31 {
				t.Fatalf("random_walk trace %q has %d steps, want 31 (init + 30 steps)", tr.Name, len(tr.Steps))
			}
		default:
			t.Fatalf("trace %q has unknown kind %q", tr.Name, tr.Kind)
		}
		ls := hostd.NewLifecycleState()

		for i, st := range tr.Steps {
			if st.Index != i {
				t.Fatalf("%s step %d: non-contiguous index %d, want %d", tr.Name, i, st.Index, i)
			}
			if (i == 0) != (st.Input.Op == "init") {
				t.Fatalf("%s step %d: op=%q violates init-at-index-0 invariant", tr.Name, i, st.Input.Op)
			}
			totalSteps++
			seenOps[st.Input.Op]++
			seenActions[st.Expected.Action]++
			if st.Expected.Err != "" {
				seenErrs[st.Expected.Err]++
			}
			if st.Expected.Action == "stop_console_rejected" {
				if st.Input.Remote {
					sawRemoteSelfLockout = true
				} else {
					sawLocalSelfLockout = true
				}
			}
			if st.Input.Op == "stop_share" && st.Input.FQDN == "" {
				sawEmptyStopShareFQDN = true
			}
			if st.Input.Op == "add_share" && st.Input.FQDN == "" {
				sawEmptyAddShareFQDN = true
			}

			before := ls.Clone()
			var (
				gotErr    error
				isPrimary bool
			)

			switch st.Input.Op {
			case "init":
				ls = hostd.NewLifecycleState()
				before = ls.Clone()

			case "connect_pen":
				isPrimary, gotErr = ls.ConnectPen(hostd.ConnectPenInput{
					Zone:           st.Input.Zone,
					PenLocked:      st.Input.PenLocked,
					OwnerMemberUID: st.Input.OwnerMemberUID,
					ConsoleFQDN:    st.Input.ConsoleFQDN,
					NoConsole:      st.Input.NoConsole,
				})
				wantPrimary := st.Expected.Action == "connect_primary_ok"
				if isPrimary != wantPrimary {
					t.Fatalf("%s step %d (connect_pen %q): isPrimary=%v, want %v (action=%s, err=%v)",
						tr.Name, st.Index, st.Input.Zone, isPrimary, wantPrimary, st.Expected.Action, gotErr)
				}

			case "disconnect_pen":
				gotErr = ls.RemoveOrKickPen(st.Input.Zone)

			case "set_primary_local":
				gotErr = ls.SetPrimaryPenLocal(st.Input.Zone, st.Input.ConsoleFQDN, st.Input.OwnerMemberUID)

			case "add_share":
				name := st.Input.FQDN
				if idx := strings.IndexByte(name, '.'); idx > 0 {
					name = name[:idx]
				}
				gotErr = ls.AddShare(st.Input.Zone, hostd.ShareSpec{
					FQDN:   st.Input.FQDN,
					Name:   name,
					Target: "http://127.0.0.1:8080",
				})

			case "stop_share":
				gotErr = ls.StopShare(st.Input.Zone, st.Input.FQDN)

			default:
				t.Fatalf("%s step %d: unknown conformance op %q", tr.Name, st.Index, st.Input.Op)
			}

			// 1. Exact success / sentinel error parity + atomicity on failure.
			switch st.Expected.Result {
			case "ok":
				if gotErr != nil {
					t.Fatalf("%s step %d (%s/%s): unexpected Go error %v, want nil",
						tr.Name, st.Index, st.Input.Op, st.Expected.Action, gotErr)
				}
				if st.Expected.Err != "" {
					t.Fatalf("%s step %d: result=ok has non-empty expected err %q", tr.Name, st.Index, st.Expected.Err)
				}
			case "err":
				wantSentinel, ok := quintErrToSentinel[st.Expected.Err]
				if !ok {
					t.Fatalf("%s step %d: unmapped Quint error code %q", tr.Name, st.Index, st.Expected.Err)
				}
				if gotErr == nil {
					t.Fatalf("%s step %d (%s/%s): Go returned nil error, want %v (%s)",
						tr.Name, st.Index, st.Input.Op, st.Expected.Action, wantSentinel, st.Expected.Err)
				}
				if !errors.Is(gotErr, wantSentinel) {
					t.Fatalf("%s step %d (%s/%s): Go error = %v, want errors.Is(_, %v) for %q",
						tr.Name, st.Index, st.Input.Op, st.Expected.Action, gotErr, wantSentinel, st.Expected.Err)
				}
				if !reflect.DeepEqual(ls, before) {
					t.Fatalf("%s step %d (%s/%s): rejected transition mutated LifecycleState!\nbefore=%+v\nafter=%+v",
						tr.Name, st.Index, st.Input.Op, st.Expected.Action, before, ls)
				}
			default:
				t.Fatalf("%s step %d: unknown expected.result %q", tr.Name, st.Index, st.Expected.Result)
			}

			// 2. Exact full LifecycleState parity against Quint state.
			assertLifecycleStateMatches(t, tr.Name, st, ls)

			// 3. Go CheckInvariants() MUST hold after every single step.
			if invErr := ls.CheckInvariants(); invErr != nil {
				t.Fatalf("%s step %d (%s/%s): CheckInvariants failed: %v",
					tr.Name, st.Index, st.Input.Op, st.Expected.Action, invErr)
			}
		}
	}

	// Coverage assertions to prevent vacuous or drifted conformance fixtures.
	if totalSteps < 150 {
		t.Fatalf("unexpectedly low replayed step count: %d (want >= 150)", totalSteps)
	}
	if seenKinds["scenario"] < 8 || seenKinds["random_walk"] < 4 {
		t.Fatalf("expected >=8 scenario traces and >=4 random_walk traces, got %v", seenKinds)
	}

	requiredOps := []string{
		"init",
		"connect_pen",
		"disconnect_pen",
		"set_primary_local",
		"add_share",
		"stop_share",
	}
	for _, op := range requiredOps {
		if seenOps[op] == 0 {
			t.Fatalf("conformance fixture did not exercise required op %q", op)
		}
	}

	requiredActions := []string{
		"connect_primary_ok",
		"connect_secondary_ok",
		"connect_noconsole_ok",
		"connect_duplicate_rejected",
		"connect_secondary_console_rejected",
		"connect_unlocked_rejected",
		"connect_missing_owner_rejected",
		"connect_invalid_console_rejected",
		"connect_invalid_zone_rejected",
		"disconnect_primary_ok",
		"disconnect_secondary_ok",
		"disconnect_unknown_rejected",
		"disconnect_invalid_zone_rejected",
		"set_primary_ok",
		"set_primary_unlocked_rejected",
		"set_primary_missing_owner_rejected",
		"set_primary_invalid_console_rejected",
		"set_primary_share_collision_rejected",
		"set_primary_unknown_rejected",
		"set_primary_invalid_zone_rejected",
		"add_share_ok",
		"add_share_duplicate_rejected",
		"add_share_console_collision_rejected",
		"add_share_invalid_fqdn_rejected",
		"add_share_unknown_pen_rejected",
		"add_share_invalid_zone_rejected",
		"stop_share_local_ok",
		"stop_share_remote_ok",
		"stop_console_rejected",
		"stop_share_not_found_rejected",
		"stop_share_unknown_pen_rejected",
		"stop_share_invalid_zone_rejected",
	}
	for _, act := range requiredActions {
		if seenActions[act] == 0 {
			t.Fatalf("conformance fixture did not exercise required action %q", act)
		}
	}

	for errCode := range quintErrToSentinel {
		if seenErrs[errCode] == 0 {
			t.Fatalf("conformance fixture did not exercise required sentinel error %q", errCode)
		}
	}

	if !sawRemoteSelfLockout || !sawLocalSelfLockout {
		t.Fatalf("expected both remote (%v) and local (%v) console self-lockout rejections",
			sawRemoteSelfLockout, sawLocalSelfLockout)
	}
	if !sawEmptyStopShareFQDN || !sawEmptyAddShareFQDN {
		t.Fatalf("expected empty-FQDN coverage for stop_share (%v) and add_share (%v)",
			sawEmptyStopShareFQDN, sawEmptyAddShareFQDN)
	}
}

func assertLifecycleStateMatches(t *testing.T, traceName string, st connectConformanceStep, got *hostd.LifecycleState) {
	t.Helper()
	want := st.Expected

	if got.PrimaryPen != want.PrimaryPen {
		t.Fatalf("%s step %d (%s): PrimaryPen=%q, want %q",
			traceName, st.Index, want.Action, got.PrimaryPen, want.PrimaryPen)
	}
	if len(got.Pens) != len(want.Pens) {
		t.Fatalf("%s step %d (%s): len(Pens)=%d, want %d",
			traceName, st.Index, want.Action, len(got.Pens), len(want.Pens))
	}

	for zone, wantPen := range want.Pens {
		gotPen, ok := got.Pens[zone]
		if !ok || gotPen == nil {
			t.Fatalf("%s step %d (%s): missing Go PenState for %q",
				traceName, st.Index, want.Action, zone)
		}
		if gotPen.Zone != wantPen.Zone {
			t.Fatalf("%s step %d (%s): pen %q Zone=%q, want %q",
				traceName, st.Index, want.Action, zone, gotPen.Zone, wantPen.Zone)
		}
		if gotPen.Primary != wantPen.Primary {
			t.Fatalf("%s step %d (%s): pen %q Primary=%v, want %v",
				traceName, st.Index, want.Action, zone, gotPen.Primary, wantPen.Primary)
		}
		if gotPen.PenLocked != wantPen.PenLocked {
			t.Fatalf("%s step %d (%s): pen %q PenLocked=%v, want %v",
				traceName, st.Index, want.Action, zone, gotPen.PenLocked, wantPen.PenLocked)
		}
		if gotPen.OwnerMemberUID != wantPen.OwnerMemberUID {
			t.Fatalf("%s step %d (%s): pen %q OwnerMemberUID=%q, want %q",
				traceName, st.Index, want.Action, zone, gotPen.OwnerMemberUID, wantPen.OwnerMemberUID)
		}
		if gotPen.ConsoleFQDN != wantPen.ConsoleFQDN {
			t.Fatalf("%s step %d (%s): pen %q ConsoleFQDN=%q, want %q",
				traceName, st.Index, want.Action, zone, gotPen.ConsoleFQDN, wantPen.ConsoleFQDN)
		}
		if gotPen.ConsoleEnabled != wantPen.ConsoleEnabled {
			t.Fatalf("%s step %d (%s): pen %q ConsoleEnabled=%v, want %v",
				traceName, st.Index, want.Action, zone, gotPen.ConsoleEnabled, wantPen.ConsoleEnabled)
		}

		gotShares := make([]string, 0, len(gotPen.Shares))
		for fqdn, spec := range gotPen.Shares {
			if spec.FQDN != fqdn {
				t.Fatalf("%s step %d (%s): pen %q share key %q mismatches spec.FQDN %q",
					traceName, st.Index, want.Action, zone, fqdn, spec.FQDN)
			}
			gotShares = append(gotShares, fqdn)
		}
		sort.Strings(gotShares)
		wantShares := slices.Clone(wantPen.Shares)
		sort.Strings(wantShares)
		if !slices.Equal(gotShares, wantShares) {
			t.Fatalf("%s step %d (%s): pen %q Shares=%v, want %v",
				traceName, st.Index, want.Action, zone, gotShares, wantShares)
		}
	}
}
