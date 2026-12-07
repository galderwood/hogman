package stats

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHTTPTableBoundsCardinalityToOther(t *testing.T) {
	tbl := NewHTTPTable([]string{"GET /api/me", "DELETE /api/devices/{id}"})
	tbl.Record("GET /api/me", 200, 3*time.Millisecond)
	tbl.Record("DELETE /api/devices/{id}", 404, 40*time.Millisecond)
	// Raw paths with secrets/handles/codes must never become map keys.
	tbl.Record("GET /api/secret-handle/PIG-1234-ABCD?tok=xyz", 404, 300*time.Millisecond)
	tbl.Record("POST /unexpected", 502, 3*time.Second)

	snap := tbl.Snapshot()
	if len(snap) != 3 {
		t.Fatalf("routes = %d, want 3 (2 known + other): %+v", len(snap), snap)
	}
	if snap["GET /api/me"].S2xx != 1 || snap["GET /api/me"].LatMs.Le5 != 1 {
		t.Fatalf("bad GET /api/me counters: %+v", snap["GET /api/me"])
	}
	if snap["DELETE /api/devices/{id}"].S4xx != 1 || snap["DELETE /api/devices/{id}"].LatMs.Le100 != 1 {
		t.Fatalf("bad DELETE counters: %+v", snap["DELETE /api/devices/{id}"])
	}
	other := snap[OtherRoute]
	if other.S4xx != 1 || other.S5xx != 1 || other.LatMs.Le500 != 1 || other.LatMs.Gt2000 != 1 {
		t.Fatalf("bad other counters: %+v", other)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"secret-handle", "PIG-1234", "tok=xyz", "/unexpected"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("raw path token %q leaked into stats JSON: %s", forbidden, raw)
		}
	}
}

func TestStatsSnapshotAndOps(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	st := New(t0)
	st.Policy.Record(true, 18*time.Millisecond)
	st.Policy.Record(false, 900*time.Millisecond)
	st.Sync.Record(true, 80*time.Millisecond)
	st.ACME.Record(false, 2500*time.Millisecond)

	snap := st.Snapshot(t0.Add(90 * time.Second))
	if snap.Service != "registrar" || snap.UptimeSec != 90 {
		t.Fatalf("unexpected header: %+v", snap)
	}
	if snap.Policy.OK != 1 || snap.Policy.Failed != 1 || snap.Policy.LatMs.Le25 != 1 || snap.Policy.LatMs.Le2000 != 1 {
		t.Fatalf("unexpected policy stats: %+v", snap.Policy)
	}
	if snap.Sync.OK != 1 || snap.Sync.Failed != 0 || snap.Sync.LatMs.Le100 != 1 {
		t.Fatalf("unexpected sync stats: %+v", snap.Sync)
	}
	if snap.ACME.OK != 0 || snap.ACME.Failed != 1 || snap.ACME.LatMs.Gt2000 != 1 {
		t.Fatalf("unexpected acme stats: %+v", snap.ACME)
	}
}
