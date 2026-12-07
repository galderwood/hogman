package mobile

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/derp/derphttp"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penapi"
)

func TestParseLinkValidationAndCaps(t *testing.T) {
	if !derphttp.HookUpgradeWebsocket.IsSet() {
		t.Fatal("derphttp.HookUpgradeWebsocket must be registered in mobile engine")
	}
	c := NewController()

	inv, err := c.ParseLink("https://bobo.gate.example.com/join#t=secret123")
	if err != nil {
		t.Fatalf("ParseLink(invite): %v", err)
	}
	if inv.Host != "bobo.gate.example.com" || inv.Kind != "invite" || inv.ForShare {
		t.Fatalf("unexpected invite parse: %+v", inv)
	}

	dev, err := c.ParseLink("https://bobo.gate.example.com/join#k=key123")
	if err != nil {
		t.Fatalf("ParseLink(device): %v", err)
	}
	if dev.Kind != "device" {
		t.Fatalf("unexpected device parse: %+v", dev)
	}

	// Server share links must be rejected on mobile.
	if _, err := c.ParseLink("https://bobo.gate.example.com/join#k=key123&for=share"); err == nil {
		t.Fatalf("expected server link to be rejected on mobile")
	}

	// Oversized input must be rejected (never truncated).
	huge := "https://bobo.gate.example.com/join#t=" + strings.Repeat("a", MaxLinkBytes)
	if _, err := c.ParseLink(huge); err == nil || !strings.Contains(err.Error(), "exceeds maximum length") {
		t.Fatalf("expected max-length rejection, got: %v", err)
	}
}

func TestJoinRejectsCustomControlCAInReleaseBuild(t *testing.T) {
	if allowCustomControlCA {
		t.Skip("running with -tags hogman_mobile_debug")
	}
	c := NewController()
	_, err := c.Join(
		t.TempDir(),
		testKey(3),
		"https://bobo.gate.example.com/join#k=key123",
		"",
		"phone",
		"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
	)
	if err == nil || !strings.Contains(err.Error(), "disabled in release builds") {
		t.Fatalf("expected release custom-CA rejection, got: %v", err)
	}
}

func TestParseUpstreamDNSJSONCapsAndValidation(t *testing.T) {
	got, err := ParseUpstreamDNSJSON(`["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]`)
	if err != nil || len(got) != 3 {
		t.Fatalf("ParseUpstreamDNSJSON valid = (%v, %v)", got, err)
	}
	if _, err := ParseUpstreamDNSJSON(`["not-an-ip"]`); err == nil {
		t.Fatalf("expected error on invalid IP")
	}
	many := make([]string, MaxUpstreamDNS+1)
	for i := range many {
		many[i] = "1.1.1.1"
	}
	rawMany, _ := json.Marshal(many)
	if _, err := ParseUpstreamDNSJSON(string(rawMany)); err == nil {
		t.Fatalf("expected error on >%d upstream servers", MaxUpstreamDNS)
	}
	if _, err := ParseUpstreamDNSJSON(strings.Repeat(" ", MaxDNSJSONBytes+1)); err == nil {
		t.Fatalf("expected error on oversized upstream_dns_json")
	}
}

func TestComputeTunnelPlanRoutesOnlyInfraAndServerPeersAs32(t *testing.T) {
	infraKey := key.NewNode().Public()
	serverKey := key.NewNode().Public()
	memberKey := key.NewNode().Public()

	infraTags := views.SliceOf([]string{"tag:infra"})
	serverTags := views.SliceOf([]string{"tag:server"})
	st := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			TailscaleIPs: []netip.Addr{
				netip.MustParseAddr("fd7a:115c:a1e0::12"),
				netip.MustParseAddr("100.64.0.12"),
			},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			infraKey: {
				Online: true,
				Tags:   &infraTags,
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
			},
			serverKey: {
				Online: true,
				Tags:   &serverTags,
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.9"),
					netip.MustParseAddr("fd7a:115c:a1e0::9"),
				},
			},
			memberKey: {
				Online: true,
				// Personal member peer (no infra/server tag): must NOT be routed or allowed!
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.77"),
				},
			},
		},
	}

	selfIP, penDNS, routes, allowed := ComputeTunnelPlan(st, "100.64.0.1")
	if selfIP != netip.MustParseAddr("100.64.0.12") {
		t.Fatalf("selfIP = %v, want 100.64.0.12", selfIP)
	}
	if penDNS != netip.MustParseAddr("100.64.0.1") {
		t.Fatalf("penDNS = %v, want 100.64.0.1", penDNS)
	}

	wantRoutes := []string{
		"100.64.0.1/32",
		"100.64.0.9/32",
		"100.100.100.100/32",
	}
	if !slices.Equal(routes, wantRoutes) {
		t.Fatalf("routes = %v, want %v", routes, wantRoutes)
	}
	if allowed[netip.MustParseAddr("100.64.0.77")] {
		t.Fatalf("member peer IP must not be in allowed DNS set")
	}
	if !allowed[netip.MustParseAddr("100.64.0.1")] || !allowed[netip.MustParseAddr("100.64.0.9")] {
		t.Fatalf("expected infra and server peers in allowed set: %v", allowed)
	}
}

func TestListPensAndForceLeaveLocalCleanup(t *testing.T) {
	c := NewController()
	dataDir := t.TempDir()
	key := testKey(5)

	for _, zone := range []string{"zeta.pens.example.com", "alpha.pens.example.com"} {
		dir := penDirPath(dataDir, zone)
		if err := savePenMeta(dir, &PenMeta{
			Zone:        zone,
			LoginServer: "https://gate.example.com",
			Portal:      "https://home." + zone,
			DNSServer:   "100.64.0.1",
			Hostname:    "phone",
		}); err != nil {
			t.Fatal(err)
		}
	}

	pens, err := c.ListPens(dataDir)
	if err != nil {
		t.Fatalf("ListPens: %v", err)
	}
	if len(pens) != 2 || pens[0].Zone != "alpha.pens.example.com" || pens[1].Zone != "zeta.pens.example.com" {
		t.Fatalf("ListPens = %+v", pens)
	}

	// Non-force leave while disconnected must refuse cleanly.
	if err := c.Leave(dataDir, key, "alpha.pens.example.com", false); err == nil {
		t.Fatalf("expected non-force leave while disconnected to refuse")
	}

	// Force leave removes the pen directory cleanly.
	if err := c.Leave(dataDir, key, "alpha.pens.example.com", true); err != nil {
		t.Fatalf("force Leave: %v", err)
	}
	if _, err := os.Stat(penDirPath(dataDir, "alpha.pens.example.com")); !os.IsNotExist(err) {
		t.Fatalf("expected pen dir removed after force leave, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(penDirPath(dataDir, "zeta.pens.example.com"), penMetaFilename)); err != nil {
		t.Fatalf("unrelated pen should remain intact: %v", err)
	}
}

type mockTUN struct {
	packets chan []byte
	closed  chan struct{}
	events  chan tun.Event
}

func newMockTUN() *mockTUN {
	return &mockTUN{
		packets: make(chan []byte, 4),
		closed:  make(chan struct{}),
		events:  make(chan tun.Event, 2),
	}
}

func (m *mockTUN) File() *os.File { return nil }
func (m *mockTUN) Read(slab []byte, pkts []tun.ReadPacket) (int, error) {
	select {
	case <-m.closed:
		return 0, os.ErrClosed
	case b := <-m.packets:
		n := copy(slab[tun.ReadPacketSpacing:], b)
		pkts[0] = tun.ReadPacket{Offset: tun.ReadPacketSpacing, Size: n}
		return 1, nil
	}
}
func (m *mockTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (m *mockTUN) MTU() (int, error)                       { return 1280, nil }
func (m *mockTUN) Name() (string, error)                   { return "mock0", nil }
func (m *mockTUN) Events() <-chan tun.Event                { return m.events }
func (m *mockTUN) BatchSize() int                          { return 1 }
func (m *mockTUN) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return nil
}

func TestSwappableTUNAttachSwapAndClose(t *testing.T) {
	sw := NewSwappableTUN(1280)
	defer sw.Close()

	readDone := make(chan string, 2)
	go func() {
		slab := make([]byte, 2048)
		pkts := make([]tun.ReadPacket, 1)
		for {
			n, err := sw.Read(slab, pkts)
			if err != nil {
				return
			}
			if n == 1 {
				p := pkts[0]
				readDone <- string(slab[p.Offset : p.Offset+p.Size])
			}
		}
	}()

	// Attach first TUN and send a packet.
	t1 := newMockTUN()
	if err := sw.Attach(t1); err != nil {
		t.Fatalf("Attach(t1): %v", err)
	}
	t1.packets <- []byte("pkt-1")
	select {
	case got := <-readDone:
		if got != "pkt-1" {
			t.Fatalf("got %q, want pkt-1", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out reading pkt-1")
	}

	// Swap to second TUN; first TUN is closed and Read continues seamlessly.
	t2 := newMockTUN()
	if err := sw.Attach(t2); err != nil {
		t.Fatalf("Attach(t2): %v", err)
	}
	t2.packets <- []byte("pkt-2")
	select {
	case got := <-readDone:
		if got != "pkt-2" {
			t.Fatalf("got %q, want pkt-2", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out reading pkt-2 after swap")
	}
}

func TestSelfDeleteOverTunnelFailsClosedWithoutConfirmedRoutesOrTUN(t *testing.T) {
	selfIP := netip.MustParseAddr("100.64.0.12")
	homeIP := netip.MustParseAddr("100.64.0.1")

	// Unconfirmed routes must refuse immediately before creating any socket.
	if err := selfDeleteOverTunnel("bobo.pens.example.com", selfIP, homeIP, "utun99", false, false, nil); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("expected unconfirmed-routes error, got: %v", err)
	}

	// Confirmed routes with a nonexistent TUN interface / inactive IP must fail closed.
	if err := selfDeleteOverTunnel("bobo.pens.example.com", selfIP, homeIP, "nonexistent_tun_99", true, false, nil); err == nil {
		t.Fatalf("expected fail-closed error when TUN interface does not exist")
	}
}

func TestComputeTunnelPlanEnforces10064CGNATRange(t *testing.T) {
	infraKey := key.NewNode().Public()
	serverKey := key.NewNode().Public()
	infraTags := views.SliceOf([]string{"tag:infra"})
	serverTags := views.SliceOf([]string{"tag:server"})

	// 1. Public/LAN peer IPs and non-CGNAT configured DNS must never enter routes or allowed set.
	st := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.12")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			infraKey: {
				Online: true,
				Tags:   &infraTags,
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("8.8.8.8"),
					netip.MustParseAddr("100.64.0.1"),
				},
			},
			serverKey: {
				Online: true,
				Tags:   &serverTags,
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("1.1.1.1"),
					netip.MustParseAddr("192.168.1.50"),
					netip.MustParseAddr("100.127.255.254"),
					netip.MustParseAddr("100.128.0.1"), // just outside 100.64.0.0/10
				},
			},
		},
	}

	selfIP, penDNS, routes, allowed := ComputeTunnelPlan(st, "8.8.8.8")
	if selfIP != netip.MustParseAddr("100.64.0.12") {
		t.Fatalf("selfIP = %v, want 100.64.0.12", selfIP)
	}
	if penDNS.IsValid() {
		t.Fatalf("non-CGNAT configuredDNS 8.8.8.8 must be rejected, got %v", penDNS)
	}
	wantRoutes := []string{
		"100.64.0.1/32",
		"100.100.100.100/32",
		"100.127.255.254/32",
	}
	if !slices.Equal(routes, wantRoutes) {
		t.Fatalf("routes = %v, want %v", routes, wantRoutes)
	}
	for _, bad := range []string{"8.8.8.8", "1.1.1.1", "192.168.1.50", "100.128.0.1"} {
		if allowed[netip.MustParseAddr(bad)] {
			t.Fatalf("non-CGNAT IP %s must not enter allowed DNS set", bad)
		}
	}

	// 2. Non-CGNAT self IP must invalidate the entire tunnel plan.
	stBadSelf := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("8.8.4.4")},
		},
		Peer: st.Peer,
	}
	badSelf, badDNS, badRoutes, badAllowed := ComputeTunnelPlan(stBadSelf, "100.64.0.1")
	if badSelf.IsValid() || badDNS.IsValid() || len(badRoutes) != 0 || len(badAllowed) != 0 {
		t.Fatalf("expected empty plan for non-CGNAT self IP, got self=%v dns=%v routes=%v allowed=%v",
			badSelf, badDNS, badRoutes, badAllowed)
	}
}

func TestLoadPenMetaCanonicalizesPortalFromZone(t *testing.T) {
	dir := t.TempDir()
	raw := `{"zone":"bobo.pens.example.com","login_server":"https://bobo.gate.example.com","portal":"market://details?id=evil","dns_server":"100.64.0.1","hostname":"phone"}`
	if err := os.WriteFile(filepath.Join(dir, penMetaFilename), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := loadPenMeta(dir)
	if err != nil {
		t.Fatalf("loadPenMeta: %v", err)
	}
	if meta.Portal != "https://home.bobo.pens.example.com" {
		t.Fatalf("Portal = %q, want canonical https://home.bobo.pens.example.com", meta.Portal)
	}
}

func TestValidateZoneNameRejectsDotTraversalAndLeaveNeverWipesAllPens(t *testing.T) {
	c := NewController()
	dataDir := t.TempDir()
	key := testKey(7)
	validZone := "keepme.pens.example.com"
	if err := savePenMeta(penDirPath(dataDir, validZone), &PenMeta{
		Zone:        validZone,
		LoginServer: "https://gate.example.com",
		Portal:      "https://home." + validZone,
		DNSServer:   "100.64.0.1",
		Hostname:    "phone",
	}); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{".", "..", "localhost", "a@b.com", "foo#bar.com", ".example.com", "example.com.", "a/b.com", "a\nb.com"} {
		if _, err := validateZoneName(bad); err == nil {
			t.Errorf("validateZoneName(%q) succeeded, want error", bad)
		}
	}

	// Attempting force leave with zone="." must fail and leave existing pens intact.
	if err := c.Leave(dataDir, key, ".", true); err == nil {
		t.Fatal("Leave(zone='.') succeeded, want error")
	}
	if _, err := os.Stat(filepath.Join(penDirPath(dataDir, validZone), penMetaFilename)); err != nil {
		t.Fatalf("existing pen was wiped after rejected zone='.': %v", err)
	}
}

func TestParseLinkShortCodesAndNoFragmentLeak(t *testing.T) {
	c := NewController()
	for _, tc := range []struct {
		raw  string
		kind string
	}{
		{"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8", "device"},
		{"https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8", "invite"},
		{"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8", "pen_code"},
		{"bobo/k7m4-p9x2-q3w8", "code"},
	} {
		got, err := c.ParseLink(tc.raw)
		if err != nil {
			t.Fatalf("ParseLink(%q): %v", tc.raw, err)
		}
		if got.Kind != tc.kind {
			t.Fatalf("ParseLink(%q).Kind = %q, want %q", tc.raw, got.Kind, tc.kind)
		}
	}
	if _, err := c.ParseLink("https://bobo.gate.example.com/join#s=k7m4-p9x2-q3w8"); err == nil {
		t.Fatal("expected #s= server share code to be rejected on mobile")
	}

	// Secret fragments must never appear in ParseLink error strings.
	const secret = "topsecretfragment999"
	for _, malformed := range []string{
		"https://bobo.gate.example.com/\x7fjoin#t=" + secret,
		"https://bobo.gate.example.com/join#t=%zz" + secret,
	} {
		out := c.ParseLinkJSON(malformed)
		if strings.Contains(out, secret) {
			t.Fatalf("ParseLinkJSON(%q) leaked secret fragment: %q", malformed, out)
		}
	}
}

func TestIsSoleOwnerLastDeviceFailsClosedAndChecksDistinctDeviceID(t *testing.T) {
	boolPtr := func(b bool) *bool { return &b }
	intPtr := func(i int) *int { return &i }

	// Fail closed when IsOwner is nil (older registrar).
	if !isSoleOwnerLastDevice(&penapi.MeView{}) {
		t.Fatal("expected fail-closed true when IsOwner is nil")
	}
	// Non-owner can leave freely.
	if isSoleOwnerLastDevice(&penapi.MeView{IsOwner: boolPtr(false)}) {
		t.Fatal("non-owner should not trigger sole-owner lock")
	}
	// Multiple owners can leave freely.
	if isSoleOwnerLastDevice(&penapi.MeView{IsOwner: boolPtr(true), Owners: intPtr(2)}) {
		t.Fatal("multi-owner should not trigger sole-owner lock")
	}
	// Sole owner with only this device (even if another server exists) is blocked.
	meLast := &penapi.MeView{
		IsOwner: boolPtr(true),
		Owners:  intPtr(1),
	}
	meLast.ThisDevice.ID = 10
	meLast.Devices = []penapi.MeDeviceView{
		{ID: 10, Kind: "personal"},
		{ID: 20, Kind: "server"},
	}
	if !isSoleOwnerLastDevice(meLast) {
		t.Fatal("sole owner on last personal device must be blocked")
	}
	// Sole owner with another distinct live personal device is allowed.
	meOther := &penapi.MeView{
		IsOwner: boolPtr(true),
		Owners:  intPtr(1),
	}
	meOther.ThisDevice.ID = 10
	meOther.Devices = []penapi.MeDeviceView{
		{ID: 10, Kind: "personal"},
		{ID: 11, Kind: "personal"},
	}
	if isSoleOwnerLastDevice(meOther) {
		t.Fatal("sole owner with another live personal device should be allowed to leave")
	}
}

func TestLeaveHonorsProbePenStatusDeletedAndSleeping(t *testing.T) {
	origProbe := probePenStatusFn
	t.Cleanup(func() { probePenStatusFn = origProbe })

	c := NewController()
	dataDir := t.TempDir()
	key := testKey(9)
	zone := "gone.pens.example.com"
	if err := savePenMeta(penDirPath(dataDir, zone), &PenMeta{
		Zone:        zone,
		LoginServer: "https://gone.gate.example.com",
		Portal:      "https://home." + zone,
		DNSServer:   "100.64.0.1",
		Hostname:    "phone",
	}); err != nil {
		t.Fatal(err)
	}

	// Sleeping pen surfaces sleeping message and still requires force.
	probePenStatusFn = func(loginServer, caFile, caPEM string, timeout time.Duration) penapi.PenStatus {
		return penapi.PenStatus{Kind: penapi.PenStatusSleeping}
	}
	if err := c.Leave(dataDir, key, zone, false); err == nil || !strings.Contains(err.Error(), "asleep") {
		t.Fatalf("sleeping Leave error = %v, want asleep guidance", err)
	}

	// Authoritatively deleted pen allows clean unforced local leave.
	probePenStatusFn = func(loginServer, caFile, caPEM string, timeout time.Duration) penapi.PenStatus {
		return penapi.PenStatus{Kind: penapi.PenStatusDeleted}
	}
	if err := c.Leave(dataDir, key, zone, false); err != nil {
		t.Fatalf("deleted pen unforced Leave failed: %v", err)
	}
	if _, err := os.Stat(penDirPath(dataDir, zone)); !os.IsNotExist(err) {
		t.Fatalf("expected deleted pen dir removed, err=%v", err)
	}
}

func TestSwappableTUNConcurrentAttachAndCloseNeverPanics(t *testing.T) {
	for i := 0; i < 64; i++ {
		sw := NewSwappableTUN(1280)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = sw.Attach(newMockTUN())
		}()
		go func() {
			defer wg.Done()
			_ = sw.Close()
		}()
		wg.Wait()
	}
}

func TestSystemUpstreamDNSFiltersStubAndLoopback(t *testing.T) {
	for _, ip := range systemUpstreamDNS() {
		if !ip.IsValid() || ip == SplitDNSStubIP || ip.IsLoopback() || ip.IsUnspecified() {
			t.Fatalf("systemUpstreamDNS returned forbidden IP %v", ip)
		}
	}
}

func TestJoinEnforcesPersonalPurposeAndShortCodeFlows(t *testing.T) {
	var lastPurpose, lastHandle string
	var returnKind string
	var requireHandle bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/hogman/v1/network":
			_, _ = w.Write([]byte(`{"zone":"bobo.example.com","login_server":"https://bobo.example.com","portal":"https://home.bobo.example.com","dns_server":"100.64.0.1"}`))
		case "/hogman/v1/redeem":
			var req struct {
				Token   string `json:"token"`
				Handle  string `json:"handle"`
				Purpose string `json:"purpose"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			lastPurpose = req.Purpose
			lastHandle = req.Handle
			if requireHandle && req.Handle == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"handle is required","code":"handle_required"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"handle":"alice","auth_key":"tskey-auth-test","kind":"` + returnKind + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origClientFn := newControlHTTPClient
	t.Cleanup(func() { newControlHTTPClient = origClientFn })
	newControlHTTPClient = func(string) (*http.Client, error) {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		// Route any pen gate host to the local TLS test server.
		baseDial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return baseDial(ctx, network, srv.Listener.Addr().String())
		}
		return &http.Client{Transport: tr}, nil
	}

	c := NewController()
	dataDir := t.TempDir()
	key := testKey(11)

	// 1. #d= personal device code redeems cleanly with empty handle and purpose="personal".
	returnKind = "personal"
	requireHandle = false
	meta, err := c.Join(dataDir, key, "https://bobo.example.com/join#d=k7m4-p9x2-q3w8", "", "iphone", "")
	if err != nil {
		t.Fatalf("Join(#d=): %v", err)
	}
	if lastPurpose != "personal" || lastHandle != "" || meta.Zone != "bobo.example.com" {
		t.Fatalf("Join(#d=) sent purpose=%q handle=%q meta=%+v", lastPurpose, lastHandle, meta)
	}

	// 2. Non-personal kind ("server" or unknown) must fail closed.
	for _, badKind := range []string{"server", "infra", "custom"} {
		returnKind = badKind
		if _, err := c.Join(dataDir, key, "https://bobo.example.com/join#d=k7m4-p9x2-q3w8", "", "iphone", ""); err == nil || !strings.Contains(err.Error(), "server share code") {
			t.Fatalf("expected fail-closed rejection for kind=%q, got: %v", badKind, err)
		}
	}

	// 3. Bare <pen>/<code> probes empty handle and returns typed error_code="handle_required".
	returnKind = "personal"
	requireHandle = true
	rawOut := c.JoinJSON(dataDir, key, "bobo.example.com/k7m4-p9x2-q3w8", "", "iphone", "")
	var env struct {
		OK        bool   `json:"ok"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal([]byte(rawOut), &env); err != nil || env.OK || env.ErrorCode != "handle_required" {
		t.Fatalf("bare code empty-handle JoinJSON = %q, want error_code=handle_required", rawOut)
	}
	if lastPurpose != "personal" {
		t.Fatalf("bare code probe sent purpose=%q, want personal", lastPurpose)
	}

	// 4. Retrying bare code with handle succeeds.
	if _, err := c.Join(dataDir, key, "bobo.example.com/k7m4-p9x2-q3w8", "alice", "iphone", ""); err != nil {
		t.Fatalf("bare code with handle failed: %v", err)
	}
	if lastHandle != "alice" || lastPurpose != "personal" {
		t.Fatalf("bare code retry sent handle=%q purpose=%q", lastHandle, lastPurpose)
	}
}

func TestTaggedSelfNodeDetectedAndPurged(t *testing.T) {
	if selfHasDisallowedTags(nil) {
		t.Fatal("nil Self should not report disallowed tags")
	}
	if selfHasDisallowedTags(&ipnstate.PeerStatus{}) {
		t.Fatal("untagged Self should not report disallowed tags")
	}
	serverTags := views.SliceOf([]string{"tag:server"})
	if !selfHasDisallowedTags(&ipnstate.PeerStatus{Tags: &serverTags}) {
		t.Fatal("tag:server Self must be rejected")
	}
	otherTags := views.SliceOf([]string{"tag:infra"})
	if !selfHasDisallowedTags(&ipnstate.PeerStatus{Tags: &otherTags}) {
		t.Fatal("any tagged Self must be rejected")
	}

	// Verify purgeRejectedPen tears down the tunnel, preserves error status,
	// and deletes the pen directory (encrypted state + profile-data).
	c := NewController()
	penDir := filepath.Join(t.TempDir(), "pens", "bobo.example.com")
	if err := os.MkdirAll(filepath.Join(penDir, "profile-data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penDir, encryptedStoreFilename), []byte("enc"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	close(done)
	at := &activeTunnel{
		zone:   "bobo.example.com",
		portal: "https://home.bobo.example.com",
		penDir: penDir,
		ctx:    ctx,
		cancel: cancel,
		done:   done,
	}
	c.mu.Lock()
	c.active = at
	c.lastStat = TunnelStatus{State: "connecting", Zone: at.zone, Portal: at.portal}
	c.mu.Unlock()

	const errMsg = "that is a server or tagged key; mobile devices join as personal devices only"
	c.purgeRejectedPen(at, errMsg)

	st := c.Status()
	if st.State != "error" || st.Error != errMsg {
		t.Fatalf("Status after purgeRejectedPen = %+v, want error=%q", st, errMsg)
	}
	if _, err := os.Stat(penDir); !os.IsNotExist(err) {
		t.Fatalf("expected penDir %s wiped after purgeRejectedPen, stat err=%v", penDir, err)
	}
	if ctx.Err() == nil {
		t.Fatal("expected tunnel context cancelled during purgeRejectedPen")
	}
}
