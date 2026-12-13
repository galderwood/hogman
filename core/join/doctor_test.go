package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDoctorCheckHostd(t *testing.T) {
	t.Parallel()

	t.Run("missing_dir_emits_no_check", func(t *testing.T) {
		t.Parallel()
		checks := doctorCheckHostdWith(filepath.Join(t.TempDir(), "does-not-exist"), func(string) int { return 0 }, func() bool { return false })
		if len(checks) != 0 {
			t.Fatalf("expected no checks for absent hosts dir, got %+v", checks)
		}
	})

	t.Run("running_hostd_reports_pens_shares_and_service", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "srv.pens.example.test"
		if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        zone,
			LoginServer: "https://srv.gate.example.test",
			Shares: []hostd.ShareSpec{
				{FQDN: "photos." + zone, Name: "photos", Target: "/srv/photos", Folder: true},
				{FQDN: "app." + zone, Name: "app", Target: "http://127.0.0.1:8080"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		checks := doctorCheckHostdWith(hostsDir, func(string) int { return 4242 }, func() bool { return true })
		if len(checks) != 1 {
			t.Fatalf("got %d checks, want 1: %+v", len(checks), checks)
		}
		c := checks[0]
		if c.Name != "hostd" || c.Status != "ok" {
			t.Fatalf("check = %+v, want name=hostd status=ok", c)
		}
		for _, want := range []string{"pid 4242", "service configured", "1 server pen(s)", "2 share(s)"} {
			if !strings.Contains(c.Detail, want) {
				t.Errorf("detail %q missing %q", c.Detail, want)
			}
		}
	})

	t.Run("stopped_hostd_with_server_pens_fails_and_suggests_start", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "srv.pens.example.test"
		if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        zone,
			LoginServer: "https://srv.gate.example.test",
			Shares: []hostd.ShareSpec{
				{FQDN: "notes." + zone, Name: "notes", Target: "http://127.0.0.1:8081"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		checks := doctorCheckHostdWith(hostsDir, func(string) int { return 0 }, func() bool { return true })
		if len(checks) != 1 {
			t.Fatalf("got %d checks, want 1: %+v", len(checks), checks)
		}
		c := checks[0]
		if c.Name != "hostd" || c.Status != "fail" || c.Fix != "hogman start" {
			t.Fatalf("stopped check = %+v, want status=fail fix='hogman start'", c)
		}
		if !strings.Contains(c.Detail, "stopped") || !strings.Contains(c.Detail, "1 server pen(s)") || !strings.Contains(c.Detail, "1 share(s)") {
			t.Fatalf("unexpected stopped detail: %q", c.Detail)
		}

		// Interrupted update marker surfaces clearly in stopped reason.
		state.WriteUpdatingMarker(hostsDir, true)
		checksInt := doctorCheckHostdWith(hostsDir, func(string) int { return 0 }, func() bool { return true })
		if len(checksInt) != 1 || checksInt[0].Status != "fail" || !strings.Contains(checksInt[0].Detail, "interrupted update") {
			t.Fatalf("interrupted check = %+v", checksInt)
		}
	})

	t.Run("corrupt_hostd_state_fails_closed", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(hostsDir, state.HostConfigFilename), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		checks := doctorCheckHostdWith(hostsDir, func(string) int { return 0 }, func() bool { return false })
		if len(checks) != 1 || checks[0].Name != "hostd" || checks[0].Status != "fail" {
			t.Fatalf("corrupt check = %+v, want status=fail", checks)
		}
	})

	t.Run("runDoctorWithHosts_marks_report_not_ok_when_hostd_stopped", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		cfgBase := filepath.Join(tmp, "hogman")
		sharesDir := filepath.Join(tmp, "hogman-shares")
		hostsDir := filepath.Join(tmp, "hogman-hosts")
		if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        "srv.pens.example.test",
			LoginServer: "https://srv.gate.example.test",
		}); err != nil {
			t.Fatal(err)
		}
		rep := runDoctorWithHosts(cfgBase, sharesDir, hostsDir, "/usr/local/bin/hogman", nil)
		if rep.OK {
			t.Fatalf("expected rep.OK=false when hostd is stopped with configured server pen: %+v", rep)
		}
		found := false
		for _, c := range rep.Checks {
			if c.Name == "hostd" && c.Status == "fail" && c.Fix == "hogman start" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected failing hostd check in report, got %+v", rep.Checks)
		}
	})
}
