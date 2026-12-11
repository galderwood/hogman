package hostd

import (
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

func TestConnectPenOptionAGateAndSecondaryBehavior(t *testing.T) {
	t.Parallel()
	s := NewLifecycleState()

	// Invalid zones fail closed without mutating state.
	for _, bad := range []string{"", " ", "../evil", "a/b", "*.example.com", "127.0.0.1"} {
		before := s.Clone()
		isPrimary, err := s.ConnectPen(ConnectPenInput{
			Zone:           bad,
			PenLocked:      true,
			OwnerMemberUID: "member-1",
			ConsoleFQDN:    "box.alpha.pens.example.com",
		})
		if !errors.Is(err, ErrInvalidZone) || isPrimary {
			t.Fatalf("ConnectPen(%q) = (%v, %v), want (false, ErrInvalidZone)", bad, isPrimary, err)
		}
		if !reflect.DeepEqual(s, before) {
			t.Fatalf("state mutated on invalid zone %q", bad)
		}
	}

	// Option A gate: unlocked pen CANNOT expose remote console.
	before := s.Clone()
	isPrimary, err := s.ConnectPen(ConnectPenInput{
		Zone:           "alpha.pens.example.com",
		PenLocked:      false,
		OwnerMemberUID: "member-1",
		ConsoleFQDN:    "box.alpha.pens.example.com",
	})
	if !errors.Is(err, ErrPenLockRequiredForConsole) || isPrimary {
		t.Fatalf("unlocked console connect = (%v, %v), want (false, ErrPenLockRequiredForConsole)", isPrimary, err)
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("state mutated after ErrPenLockRequiredForConsole")
	}

	// Option A gate: missing owner member UID rejected.
	isPrimary, err = s.ConnectPen(ConnectPenInput{
		Zone:        "alpha.pens.example.com",
		PenLocked:   true,
		ConsoleFQDN: "box.alpha.pens.example.com",
	})
	if !errors.Is(err, ErrOwnerMemberUIDRequired) || isPrimary {
		t.Fatalf("missing owner UID = (%v, %v), want (false, ErrOwnerMemberUIDRequired)", isPrimary, err)
	}

	// Option A gate: invalid / wildcard / cross-zone / apex ConsoleFQDN rejected.
	for _, badFQDN := range []string{
		"",
		"alpha.pens.example.com",
		"*.alpha.pens.example.com",
		"box.beta.pens.example.com",
		"bad..alpha.pens.example.com",
		"127.0.0.1",
	} {
		isPrimary, err = s.ConnectPen(ConnectPenInput{
			Zone:           "alpha.pens.example.com",
			PenLocked:      true,
			OwnerMemberUID: "member-1",
			ConsoleFQDN:    badFQDN,
		})
		if !errors.Is(err, ErrInvalidConsoleFQDN) || isPrimary {
			t.Fatalf("ConnectPen(ConsoleFQDN=%q) = (%v, %v), want (false, ErrInvalidConsoleFQDN)", badFQDN, isPrimary, err)
		}
	}
	if len(s.Pens) != 0 || s.PrimaryPen != "" {
		t.Fatalf("failed connects left state dirty: %+v", s)
	}

	// Valid primary pen connect succeeds and normalizes casing/trailing dots.
	isPrimary, err = s.ConnectPen(ConnectPenInput{
		Zone:           "Alpha.Pens.Example.Com.",
		PenLocked:      true,
		OwnerMemberUID: "  member-1  ",
		ConsoleFQDN:    "Box.Alpha.Pens.Example.Com.",
	})
	if err != nil || !isPrimary {
		t.Fatalf("primary ConnectPen = (%v, %v), want (true, nil)", isPrimary, err)
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants after primary connect: %v", err)
	}
	if s.PrimaryPen != "alpha.pens.example.com" {
		t.Fatalf("PrimaryPen = %q", s.PrimaryPen)
	}
	p := s.Pens["alpha.pens.example.com"]
	if !p.Primary || !p.ConsoleEnabled || !p.PenLocked || p.OwnerMemberUID != "member-1" || p.ConsoleFQDN != "box.alpha.pens.example.com" {
		t.Fatalf("unexpected primary pen state: %+v", p)
	}

	// Duplicate zone rejected.
	if _, err := s.ConnectPen(ConnectPenInput{Zone: "alpha.pens.example.com", NoConsole: true}); !errors.Is(err, ErrPenAlreadyConnected) {
		t.Fatalf("duplicate connect err = %v, want ErrPenAlreadyConnected", err)
	}

	// Secondary pen attempting to expose a console MUST fail closed and never overwrite primary.
	before = s.Clone()
	isPrimary, err = s.ConnectPen(ConnectPenInput{
		Zone:           "beta.pens.example.com",
		PenLocked:      true,
		OwnerMemberUID: "member-2",
		ConsoleFQDN:    "box.beta.pens.example.com",
	})
	if !errors.Is(err, ErrSecondaryCannotExposeConsole) || isPrimary {
		t.Fatalf("secondary with console = (%v, %v), want (false, ErrSecondaryCannotExposeConsole)", isPrimary, err)
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("state mutated after ErrSecondaryCannotExposeConsole")
	}

	// Secondary pen without ConsoleFQDN attaches cleanly as shares-only (locked or unlocked).
	isPrimary, err = s.ConnectPen(ConnectPenInput{
		Zone:      "beta.pens.example.com",
		PenLocked: true,
	})
	if err != nil || isPrimary {
		t.Fatalf("secondary locked connect = (%v, %v), want (false, nil)", isPrimary, err)
	}
	isPrimary, err = s.ConnectPen(ConnectPenInput{
		Zone:      "gamma.pens.example.com",
		PenLocked: false,
		NoConsole: true,
	})
	if err != nil || isPrimary {
		t.Fatalf("secondary unlocked connect = (%v, %v), want (false, nil)", isPrimary, err)
	}
	if s.PrimaryPen != "alpha.pens.example.com" {
		t.Fatalf("PrimaryPen changed to %q", s.PrimaryPen)
	}
	if s.Pens["beta.pens.example.com"].ConsoleEnabled || s.Pens["beta.pens.example.com"].Primary {
		t.Fatalf("beta must be shares-only: %+v", s.Pens["beta.pens.example.com"])
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants after secondary connects: %v", err)
	}
}

func TestConnectPenNoConsoleWorksWithoutPenLock(t *testing.T) {
	t.Parallel()
	s := NewLifecycleState()

	isPrimary, err := s.ConnectPen(ConnectPenInput{
		Zone:      "open.pens.example.com",
		PenLocked: false,
		NoConsole: true,
	})
	if err != nil || isPrimary {
		t.Fatalf("unlocked NoConsole connect = (%v, %v), want (false, nil)", isPrimary, err)
	}
	if s.PrimaryPen != "" {
		t.Fatalf("PrimaryPen = %q, want empty", s.PrimaryPen)
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants: %v", err)
	}

	// Can still add shares on a shares-only unlocked pen.
	if err := s.AddShare("open.pens.example.com", ShareSpec{
		FQDN:   "app.open.pens.example.com",
		Name:   "app",
		Target: "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("AddShare on unlocked shares-only pen: %v", err)
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants after AddShare: %v", err)
	}
}

func TestRemovePrimaryNeverAutoPromotesAndSetPrimaryLocal(t *testing.T) {
	t.Parallel()
	s := NewLifecycleState()

	if _, err := s.ConnectPen(ConnectPenInput{
		Zone:           "alpha.pens.example.com",
		PenLocked:      true,
		OwnerMemberUID: "owner-a",
		ConsoleFQDN:    "host.alpha.pens.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConnectPen(ConnectPenInput{
		Zone:      "beta.pens.example.com",
		PenLocked: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConnectPen(ConnectPenInput{
		Zone:      "gamma.pens.example.com",
		PenLocked: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Add shares on alpha and beta.
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{
		FQDN:   "web.alpha.pens.example.com",
		Name:   "web",
		Target: "http://127.0.0.1:3000",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddShare("beta.pens.example.com", ShareSpec{
		FQDN:   "api.beta.pens.example.com",
		Name:   "api",
		Target: "http://127.0.0.1:4000",
	}); err != nil {
		t.Fatal(err)
	}

	// SetPrimaryPenLocal fails closed on unlocked pen, colliding share FQDN, missing pen, empty owner.
	if err := s.SetPrimaryPenLocal("gamma.pens.example.com", "host.gamma.pens.example.com", "owner-g"); !errors.Is(err, ErrPenLockRequiredForConsole) {
		t.Fatalf("promote unlocked = %v, want ErrPenLockRequiredForConsole", err)
	}
	if err := s.SetPrimaryPenLocal("beta.pens.example.com", "api.beta.pens.example.com", "owner-b"); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("promote colliding FQDN = %v, want ErrShareAlreadyExists", err)
	}
	if err := s.SetPrimaryPenLocal("missing.pens.example.com", "host.missing.pens.example.com", "owner-m"); !errors.Is(err, ErrPenNotFound) {
		t.Fatalf("promote missing = %v, want ErrPenNotFound", err)
	}
	if err := s.SetPrimaryPenLocal("beta.pens.example.com", "host.beta.pens.example.com", "   "); !errors.Is(err, ErrOwnerMemberUIDRequired) {
		t.Fatalf("promote empty owner = %v, want ErrOwnerMemberUIDRequired", err)
	}
	if s.PrimaryPen != "alpha.pens.example.com" {
		t.Fatalf("failed SetPrimaryPenLocal altered PrimaryPen to %q", s.PrimaryPen)
	}

	// Promoting beta demotes alpha while leaving alpha's shares intact.
	if err := s.SetPrimaryPenLocal("beta.pens.example.com", "host.beta.pens.example.com", "owner-b"); err != nil {
		t.Fatalf("SetPrimaryPenLocal(beta): %v", err)
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants after promote: %v", err)
	}
	if s.PrimaryPen != "beta.pens.example.com" {
		t.Fatalf("PrimaryPen = %q, want beta.pens.example.com", s.PrimaryPen)
	}
	alpha := s.Pens["alpha.pens.example.com"]
	if alpha.Primary || alpha.ConsoleEnabled || alpha.ConsoleFQDN != "" {
		t.Fatalf("old primary not cleanly demoted: %+v", alpha)
	}
	if _, ok := alpha.Shares["web.alpha.pens.example.com"]; !ok {
		t.Fatal("old primary's app share was lost on demotion")
	}

	// Kicking primary beta clears PrimaryPen and NEVER auto-promotes alpha or gamma.
	if err := s.RemoveOrKickPen("beta.pens.example.com"); err != nil {
		t.Fatalf("RemoveOrKickPen(beta): %v", err)
	}
	if s.PrimaryPen != "" {
		t.Fatalf("PrimaryPen = %q after kicking primary, want empty (no auto-promotion)", s.PrimaryPen)
	}
	for zone, p := range s.Pens {
		if p.Primary || p.ConsoleEnabled || p.ConsoleFQDN != "" {
			t.Fatalf("pen %q unexpectedly auto-promoted: %+v", zone, p)
		}
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants after kick: %v", err)
	}
	if err := s.RemoveOrKickPen("beta.pens.example.com"); !errors.Is(err, ErrPenNotFound) {
		t.Fatalf("repeat RemoveOrKickPen err = %v, want ErrPenNotFound", err)
	}
}

func TestShareRoutesAndConsoleSelfLockoutGuard(t *testing.T) {
	t.Parallel()
	s := NewLifecycleState()

	if _, err := s.ConnectPen(ConnectPenInput{
		Zone:           "alpha.pens.example.com",
		PenLocked:      true,
		OwnerMemberUID: "owner-1",
		ConsoleFQDN:    "console.alpha.pens.example.com",
	}); err != nil {
		t.Fatal(err)
	}

	// Cannot add share colliding with ConsoleFQDN.
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{
		FQDN:   "CONSOLE.alpha.pens.example.com.",
		Name:   "console",
		Target: "http://127.0.0.1:9999",
	}); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("AddShare colliding with console = %v, want ErrShareAlreadyExists", err)
	}

	// Cannot stop the console route (self-lockout guard).
	if err := s.StopShare("alpha.pens.example.com", "CONSOLE.alpha.pens.example.com."); !errors.Is(err, ErrCannotStopConsoleRoute) {
		t.Fatalf("StopShare(console) = %v, want ErrCannotStopConsoleRoute", err)
	}

	// Add, duplicate-reject, stop, and stop-missing for regular share.
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{
		FQDN:   "Photos.Alpha.Pens.Example.Com",
		Name:   "photos",
		Target: "/srv/photos",
		Folder: true,
	}); err != nil {
		t.Fatalf("AddShare(photos): %v", err)
	}
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{
		FQDN:   "photos.alpha.pens.example.com",
		Name:   "photos",
		Target: "/srv/photos",
	}); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("duplicate AddShare = %v, want ErrShareAlreadyExists", err)
	}
	if err := s.StopShare("alpha.pens.example.com", "photos.alpha.pens.example.com"); err != nil {
		t.Fatalf("StopShare(photos): %v", err)
	}
	if err := s.StopShare("alpha.pens.example.com", "photos.alpha.pens.example.com"); !errors.Is(err, ErrShareNotFound) {
		t.Fatalf("repeat StopShare = %v, want ErrShareNotFound", err)
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants: %v", err)
	}
}

func TestLifecycleCloneIndependenceAndEdgeTransitions(t *testing.T) {
	t.Parallel()
	s := NewLifecycleState()

	// Locked pen attached with NoConsole=true starts shares-only, then can be promoted locally.
	isPrimary, err := s.ConnectPen(ConnectPenInput{
		Zone:      "alpha.pens.example.com",
		PenLocked: true,
		NoConsole: true,
	})
	if err != nil || isPrimary || s.PrimaryPen != "" {
		t.Fatalf("ConnectPen locked NoConsole = (%v, %v), primary=%q", isPrimary, err, s.PrimaryPen)
	}
	if err := s.SetPrimaryPenLocal("alpha.pens.example.com", "box.alpha.pens.example.com", "owner-1"); err != nil {
		t.Fatalf("SetPrimaryPenLocal promote from shares-only: %v", err)
	}
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{
		FQDN:   "app.alpha.pens.example.com",
		Name:   "app",
		Target: "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatal(err)
	}

	// Re-running SetPrimaryPenLocal on current primary rotates ConsoleFQDN/OwnerMemberUID cleanly.
	if err := s.SetPrimaryPenLocal("alpha.pens.example.com", "box2.alpha.pens.example.com", "owner-2"); err != nil {
		t.Fatalf("SetPrimaryPenLocal rotate same primary: %v", err)
	}
	if p := s.Pens["alpha.pens.example.com"]; p.ConsoleFQDN != "box2.alpha.pens.example.com" || p.OwnerMemberUID != "owner-2" {
		t.Fatalf("rotate did not update primary: %+v", p)
	}
	if _, ok := s.Pens["alpha.pens.example.com"].Shares["app.alpha.pens.example.com"]; !ok {
		t.Fatal("rotate lost existing share")
	}

	// Clone deep-copies Pens and Shares independently.
	cp := s.Clone()
	cp.PrimaryPen = ""
	cp.Pens["alpha.pens.example.com"].ConsoleEnabled = false
	cp.Pens["alpha.pens.example.com"].Shares["new.alpha.pens.example.com"] = ShareSpec{FQDN: "new.alpha.pens.example.com"}
	if s.PrimaryPen != "alpha.pens.example.com" || !s.Pens["alpha.pens.example.com"].ConsoleEnabled {
		t.Fatal("mutating clone affected original LifecycleState")
	}
	if _, leaked := s.Pens["alpha.pens.example.com"].Shares["new.alpha.pens.example.com"]; leaked {
		t.Fatal("mutating cloned Shares map leaked into original")
	}
	var nilState *LifecycleState
	if nilState.Clone() != nil {
		t.Fatal("nil.Clone() must return nil")
	}

	// AddShare / StopShare edge errors.
	if err := s.AddShare("missing.pens.example.com", ShareSpec{FQDN: "a.missing.pens.example.com"}); !errors.Is(err, ErrPenNotFound) {
		t.Fatalf("AddShare missing pen = %v, want ErrPenNotFound", err)
	}
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{FQDN: "*.alpha.pens.example.com"}); !errors.Is(err, ErrInvalidShareFQDN) {
		t.Fatalf("AddShare wildcard = %v, want ErrInvalidShareFQDN", err)
	}
	if err := s.AddShare("alpha.pens.example.com", ShareSpec{FQDN: "app.other.pens.example.com"}); !errors.Is(err, ErrInvalidShareFQDN) {
		t.Fatalf("AddShare cross-zone = %v, want ErrInvalidShareFQDN", err)
	}
	if err := s.StopShare("missing.pens.example.com", "a.missing.pens.example.com"); !errors.Is(err, ErrPenNotFound) {
		t.Fatalf("StopShare missing pen = %v, want ErrPenNotFound", err)
	}
	if err := s.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants: %v", err)
	}
}

func TestCheckInvariantsDetectsAllCorruptStates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		state   *LifecycleState
		wantErr error
	}{
		{
			name:    "nil state",
			state:   nil,
			wantErr: ErrInvariantViolation,
		},
		{
			name: "primary pen missing from map",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens:       map[string]*PenState{},
			},
			wantErr: ErrInvariantViolation,
		},
		{
			name: "console enabled without PenLock",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens: map[string]*PenState{
					"alpha.pens.example.com": {
						Zone:           "alpha.pens.example.com",
						Primary:        true,
						PenLocked:      false,
						OwnerMemberUID: "u1",
						ConsoleFQDN:    "box.alpha.pens.example.com",
						ConsoleEnabled: true,
					},
				},
			},
			wantErr: ErrPenLockRequiredForConsole,
		},
		{
			name: "console enabled on secondary pen",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens: map[string]*PenState{
					"alpha.pens.example.com": {
						Zone:           "alpha.pens.example.com",
						Primary:        true,
						PenLocked:      true,
						OwnerMemberUID: "u1",
						ConsoleFQDN:    "box.alpha.pens.example.com",
						ConsoleEnabled: true,
					},
					"beta.pens.example.com": {
						Zone:           "beta.pens.example.com",
						Primary:        false,
						PenLocked:      true,
						OwnerMemberUID: "u2",
						ConsoleFQDN:    "box.beta.pens.example.com",
						ConsoleEnabled: true,
					},
				},
			},
			wantErr: ErrConsoleRequiresPrimaryPen,
		},
		{
			name: "secondary pen has dangling ConsoleFQDN",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens: map[string]*PenState{
					"alpha.pens.example.com": {
						Zone:           "alpha.pens.example.com",
						Primary:        true,
						PenLocked:      true,
						OwnerMemberUID: "u1",
						ConsoleFQDN:    "box.alpha.pens.example.com",
						ConsoleEnabled: true,
					},
					"beta.pens.example.com": {
						Zone:           "beta.pens.example.com",
						Primary:        false,
						PenLocked:      true,
						ConsoleFQDN:    "box.beta.pens.example.com",
						ConsoleEnabled: false,
					},
				},
			},
			wantErr: ErrSecondaryCannotExposeConsole,
		},
		{
			name: "console FQDN duplicated in shares",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens: map[string]*PenState{
					"alpha.pens.example.com": {
						Zone:           "alpha.pens.example.com",
						Primary:        true,
						PenLocked:      true,
						OwnerMemberUID: "u1",
						ConsoleFQDN:    "box.alpha.pens.example.com",
						ConsoleEnabled: true,
						Shares: map[string]ShareSpec{
							"box.alpha.pens.example.com": {FQDN: "box.alpha.pens.example.com"},
						},
					},
				},
			},
			wantErr: ErrInvariantViolation,
		},
		{
			name: "console enabled with empty owner UID",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens: map[string]*PenState{
					"alpha.pens.example.com": {
						Zone:           "alpha.pens.example.com",
						Primary:        true,
						PenLocked:      true,
						OwnerMemberUID: "",
						ConsoleFQDN:    "box.alpha.pens.example.com",
						ConsoleEnabled: true,
					},
				},
			},
			wantErr: ErrOwnerMemberUIDRequired,
		},
		{
			name: "console enabled with wildcard ConsoleFQDN",
			state: &LifecycleState{
				PrimaryPen: "alpha.pens.example.com",
				Pens: map[string]*PenState{
					"alpha.pens.example.com": {
						Zone:           "alpha.pens.example.com",
						Primary:        true,
						PenLocked:      true,
						OwnerMemberUID: "u1",
						ConsoleFQDN:    "*.alpha.pens.example.com",
						ConsoleEnabled: true,
					},
				},
			},
			wantErr: ErrInvalidConsoleFQDN,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.state.CheckInvariants()
			if err == nil {
				t.Fatalf("CheckInvariants succeeded, want %v", tc.wantErr)
			}
			if !errors.Is(err, ErrInvariantViolation) {
				t.Fatalf("err %v does not wrap ErrInvariantViolation", err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestLifecycleRandomizedStateTransitionsPreserveInvariantsAndAtomicity(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(42))
	zones := []string{
		"alpha.pens.example.com",
		"beta.pens.example.com",
		"gamma.pens.example.com",
		"delta.pens.example.com",
	}
	shareNames := []string{"app", "docs", "console", "metrics"}
	owners := []string{"", "owner-1", "owner-2"}

	s := NewLifecycleState()
	for step := 0; step < 2500; step++ {
		before := s.Clone()
		z := zones[rng.Intn(len(zones))]
		op := rng.Intn(5)
		var opErr error
		switch op {
		case 0: // ConnectPen
			consoleFQDN := ""
			if rng.Intn(2) == 0 {
				consoleFQDN = fmt.Sprintf("console.%s", z)
			}
			_, opErr = s.ConnectPen(ConnectPenInput{
				Zone:           z,
				PenLocked:      rng.Intn(2) == 0,
				OwnerMemberUID: owners[rng.Intn(len(owners))],
				ConsoleFQDN:    consoleFQDN,
				NoConsole:      rng.Intn(2) == 0,
			})
		case 1: // RemoveOrKickPen
			prevPrimary := s.PrimaryPen
			opErr = s.RemoveOrKickPen(z)
			if opErr == nil && prevPrimary == z && s.PrimaryPen != "" {
				t.Fatalf("step %d: kicking primary %s auto-promoted %s", step, z, s.PrimaryPen)
			}
		case 2: // SetPrimaryPenLocal
			name := shareNames[rng.Intn(len(shareNames))]
			opErr = s.SetPrimaryPenLocal(z, fmt.Sprintf("%s.%s", name, z), owners[rng.Intn(len(owners))])
		case 3: // AddShare
			name := shareNames[rng.Intn(len(shareNames))]
			opErr = s.AddShare(z, ShareSpec{
				FQDN:   fmt.Sprintf("%s.%s", name, z),
				Name:   name,
				Target: "http://127.0.0.1:8080",
			})
		case 4: // StopShare
			name := shareNames[rng.Intn(len(shareNames))]
			fqdn := fmt.Sprintf("%s.%s", name, z)
			wasConsole := false
			if p, ok := s.Pens[z]; ok && p.ConsoleEnabled && p.ConsoleFQDN == fqdn {
				wasConsole = true
			}
			opErr = s.StopShare(z, fqdn)
			if wasConsole && !errors.Is(opErr, ErrCannotStopConsoleRoute) {
				t.Fatalf("step %d: StopShare on console %s returned %v, want ErrCannotStopConsoleRoute", step, fqdn, opErr)
			}
		}

		// Atomicity check: failed transitions MUST leave state completely untouched.
		if opErr != nil && !reflect.DeepEqual(s, before) {
			t.Fatalf("step %d (op=%d, err=%v): state mutated on error!\nbefore=%+v\nafter=%+v", step, op, opErr, before, s)
		}
		// Invariant check: MUST hold after every single step.
		if err := s.CheckInvariants(); err != nil {
			t.Fatalf("step %d (op=%d): invariant violated: %v", step, op, err)
		}
	}
}
