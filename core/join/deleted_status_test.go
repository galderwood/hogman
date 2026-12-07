package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDeletedRunningAgentSurfacesEverywhereAndKeepsFiles(t *testing.T) {
	cfgBase := t.TempDir()
	sharesDir := t.TempDir()
	zone := "gone.pens.hogman.network"
	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pick a valid Hogman loopback port in 17000..26999 so CollectPens accepts it.
	addr, err := agent.PickLocalAddr(zone)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://gone.gate.hogman.network",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   ln.Addr().String(),
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}
	tok, err := state.WriteStatusToken(penDir)
	if err != nil {
		t.Fatal(err)
	}

	a := agent.New(cfg, nil)
	a.ConfigBase = cfgBase
	a.StatusToken = tok
	a.MarkDeleted(1796000000)

	srv := &http.Server{Handler: a}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 1. nativehost.CollectPens reports deleted=true, state="deleted", up=false, port=0.
	pens, _ := nativehost.CollectPens(cfgBase)
	if len(pens) != 1 {
		t.Fatalf("CollectPens = %+v, want 1 entry", pens)
	}
	if !pens[0].Deleted || pens[0].State != "deleted" || pens[0].Up || pens[0].Port != 0 {
		t.Fatalf("CollectPens[0] = %+v, want deleted=true state=deleted up=false port=0", pens[0])
	}

	// 2. hogman status reports deleted — run ~/hogman leave <zone> (and deleted:true in JSON).
	stOut := buildStatusOutput(cfgBase, sharesDir)
	if len(stOut.Pens) != 1 {
		t.Fatalf("buildStatusOutput.Pens = %+v, want 1", stOut.Pens)
	}
	wantStatus := fmt.Sprintf("deleted — run %s leave %s", cliHintBinary(runtime.GOOS), zone)
	if !stOut.Pens[0].Deleted || stOut.Pens[0].Up || stOut.Pens[0].Port != 0 || stOut.Pens[0].State != wantStatus {
		t.Fatalf("status pen = %+v, want deleted=true up=false port=0 state=%q", stOut.Pens[0], wantStatus)
	}

	// 3. hogman doctor reports fail (rep.OK == false) with leave hint even when no external probe is supplied.
	rep := runDoctor(cfgBase, sharesDir, "/usr/local/bin/hogman")
	var found *doctorCheck
	for i := range rep.Checks {
		if rep.Checks[i].Name == "pen:"+zone {
			found = &rep.Checks[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("doctor missing check for pen:%s: %+v", zone, rep.Checks)
	}
	if rep.OK || found.Status != "fail" || !strings.Contains(found.Detail, "deleted — run 'hogman leave "+zone+"'") || found.Fix != "hogman leave "+zone {
		t.Fatalf("doctor check = %+v (rep.OK=%v), want fail with leave hint and OK=false", *found, rep.OK)
	}

	// 4. Local files stay intact.
	if _, err := os.Stat(filepath.Join(penDir, "config.json")); err != nil {
		t.Fatalf("config.json unexpectedly removed: %v", err)
	}
}

func TestDoctorProbesUpPensInParallelAndFailsOnlyOnConfirmedDelete(t *testing.T) {
	cfgBase := t.TempDir()
	sharesDir := t.TempDir()

	startLivePen := func(zone string) {
		t.Helper()
		penDir := filepath.Join(cfgBase, zone)
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		addr, err := agent.PickLocalAddr(zone)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		cfg := &state.AgentConfig{
			Zone:        zone,
			LoginServer: "https://" + strings.Split(zone, ".")[0] + ".gate.hogman.network",
			DNSServer:   "100.64.0.1",
			Hostname:    "laptop",
			ProxyAddr:   ln.Addr().String(),
		}
		if err := cfg.Save(penDir); err != nil {
			t.Fatal(err)
		}
		tok, err := state.WriteStatusToken(penDir)
		if err != nil {
			t.Fatal(err)
		}
		a := agent.New(cfg, nil)
		a.ConfigBase = cfgBase
		a.StatusToken = tok
		a.SetReady(true, []string{"100.64.0.2"})
		srv := &http.Server{Handler: a}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
	}

	goneZone := "gone-up.pens.hogman.network"
	offlineZone := "offline-up.pens.hogman.network"
	liveZone := "live-up.pens.hogman.network"
	startLivePen(goneZone)
	startLivePen(offlineZone)
	startLivePen(liveZone)

	// Rendezvous barrier proves probes across up pens execute in parallel.
	var arrivedMu sync.Mutex
	arrived := 0
	allArrived := make(chan struct{})
	rep := runDoctorWithProbe(cfgBase, sharesDir, "/usr/local/bin/hogman", func(cfg *state.AgentConfig) penapi.PenStatus {
		arrivedMu.Lock()
		arrived++
		if arrived == 3 {
			close(allArrived)
		}
		arrivedMu.Unlock()
		select {
		case <-allArrived:
		case <-time.After(2 * time.Second):
			t.Errorf("doctor probes did not run in parallel for %s", cfg.Zone)
		}
		switch cfg.Zone {
		case goneZone:
			return penapi.PenStatus{Kind: penapi.PenStatusDeleted, StatusCode: 410}
		case offlineZone:
			return penapi.PenStatus{Kind: penapi.PenStatusUnreachable, Err: fmt.Errorf("offline")}
		default:
			return penapi.PenStatus{Kind: penapi.PenStatusActive, StatusCode: 200}
		}
	})

	byName := map[string]doctorCheck{}
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	if rep.OK {
		t.Fatalf("rep.OK = true when an up pen was confirmed deleted; checks=%+v", rep.Checks)
	}
	if c := byName["pen:"+goneZone]; c.Status != "fail" || c.Fix != "hogman leave "+goneZone || !strings.Contains(c.Detail, "deleted") {
		t.Fatalf("gone-up check = %+v, want fail with leave fix", c)
	}
	if c := byName["pen:"+offlineZone]; c.Status != "ok" || !strings.HasPrefix(c.Detail, "up on 127.0.0.1:") {
		t.Fatalf("offline-up check = %+v, want ok (offline host must not false-fail)", c)
	}
	if c := byName["pen:"+liveZone]; c.Status != "ok" || !strings.HasPrefix(c.Detail, "up on 127.0.0.1:") {
		t.Fatalf("live-up check = %+v, want ok", c)
	}

	// Verify offline + live pens without any deleted pen keep rep.OK == true.
	repOnline := runDoctorWithProbe(cfgBase, sharesDir, "/usr/local/bin/hogman", func(cfg *state.AgentConfig) penapi.PenStatus {
		return penapi.PenStatus{Kind: penapi.PenStatusUnreachable, Err: fmt.Errorf("offline")}
	})
	for _, zone := range []string{goneZone, offlineZone, liveZone} {
		var got doctorCheck
		for _, c := range repOnline.Checks {
			if c.Name == "pen:"+zone {
				got = c
				break
			}
		}
		if got.Status != "ok" {
			t.Fatalf("offline run pen:%s = %+v, want ok", zone, got)
		}
	}
}
