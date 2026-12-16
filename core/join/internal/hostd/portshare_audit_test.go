package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// ---------------------------------------------------------------------------
// GS-CRIT-01: hostd PortShareSAS computation, ApproveCmd, FormatPortShareUnshareCmd
// ---------------------------------------------------------------------------

func TestGS_CRIT_01_HostdPortShareSASAndApproveCmd(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	hostsBase := filepath.Join(t.TempDir(), "hogman-hosts")
	if err := SavePenConfig(hostsBase, &PenConfig{
		Version:        PenConfigVersion,
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: mustUUIDv7(t),
	}); err != nil {
		t.Fatalf("SavePenConfig: %v", err)
	}

	topo := newFakeMeshTopology("100.64.0.2")
	selfPub := penlock.NodePublicBytes(topo.selfKey)
	verifier := newPortShareStubVerifier(true)
	stateID, err := verifier.TKAStateID()
	if err != nil {
		t.Fatalf("TKAStateID: %v", err)
	}

	var nextID atomic.Int64
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/port-shares" && r.Body != nil {
			var req penapi.CreatePortShareReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := nextID.Add(1)
			body, _ := json.Marshal(map[string]any{
				"port_share": penapi.PortShareDTO{
					ID:     id,
					Name:   req.Name,
					SubPen: req.SubPen,
					Proto:  req.Proto,
					Ports:  req.Ports,
				},
			})
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{}`)),
		}, nil
	})}

	rt := &portShareFakeRuntime{
		zone:     zone,
		hc:       hc,
		verifier: verifier,
		topo:     topo,
		tcpLn:    newPipeTCPListener(),
		udpPC:    newFakeMeshPacketConn("100.64.0.2:41646"),
	}

	d, err := NewDaemon(DaemonConfig{
		HostsBase: hostsBase,
		OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: func(share.ACMEConfig) (HostCertHandle, error) {
			return &stubHostCert{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("d.Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	// 1. Sub-pen port share produces exact SAS fields and `--subpen ... --sas ... --pen ...` command.
	res, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:   "valheim",
		SubPen: "game-night",
		Proto:  portshare.ProtoUDP,
		Ports:  []uint16{2456, 2457},
	})
	if err != nil {
		t.Fatalf("EnsurePortShare(valheim): %v", err)
	}
	wantSAS, err := penlock.ComputePortShareSAS(zone, stateID, selfPub, "game-night", "valheim", portshare.ProtoUDP, []uint16{2456, 2457})
	if err != nil {
		t.Fatalf("ComputePortShareSAS: %v", err)
	}
	wantCmd := fmt.Sprintf("hogman lock approve-port-share valheim --subpen game-night --sas %s --pen %s", wantSAS.Numeric, zone)
	if !res.NeedsPenLockApproval || res.PendingPortShareApproval == nil {
		t.Fatalf("expected PendingPortShareApproval, got %+v", res)
	}
	p := res.PendingPortShareApproval
	if p.PortShareSAS != wantSAS.String() ||
		p.PortShareSASCode != wantSAS.Numeric ||
		p.PortShareSASWords != wantSAS.WordsString() ||
		p.ApproveCmd != wantCmd ||
		res.ApproveCmd != wantCmd {
		t.Fatalf("PendingPortShareApproval mismatch:\n got: %+v\nwant: sas=%q code=%q words=%q cmd=%q",
			p, wantSAS.String(), wantSAS.Numeric, wantSAS.WordsString(), wantCmd)
	}

	// 2. Once approved with matching spec, NeedsPenLockApproval clears.
	verifier.ApprovePortShare(zone, selfPub, res.PortShare)
	res2, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:   "valheim",
		SubPen: "game-night",
		Proto:  portshare.ProtoUDP,
		Ports:  []uint16{2456, 2457},
	})
	if err != nil {
		t.Fatalf("EnsurePortShare(approved): %v", err)
	}
	if res2.NeedsPenLockApproval || res2.PendingPortShareApproval != nil || res2.ApproveCmd != "" {
		t.Fatalf("expected no pending approval after attestation, got %+v", res2)
	}

	// 3. FormatPortShareUnshareCmd produces the real CLI command.
	if got := FormatPortShareUnshareCmd(zone, "game-night", "valheim"); got != "hogman share stop valheim --subpen game-night --pen "+zone {
		t.Fatalf("FormatPortShareUnshareCmd = %q", got)
	}
	if got := FormatPortShareUnshareCmd(zone, "", "minecraft"); got != "hogman share stop minecraft --pen "+zone {
		t.Fatalf("FormatPortShareUnshareCmd(parent) = %q", got)
	}
}

// ---------------------------------------------------------------------------
// GS-HIGH-08: Post-Auth / Pre-Registration Revocation, Sweep & Route TOCTOU Fence
// ---------------------------------------------------------------------------

func TestGS_HIGH_08_PostAuthPreRegistrationTOCTOUFence_TCPAndUDP(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"

	t.Run("TCP_MidHandshake_SweepLocked_DuringDialTCP", func(t *testing.T) {
		t.Parallel()
		var backendBytes atomic.Int64
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		echoPort := uint16(ln.Addr().(*net.TCPAddr).Port)
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					n, _ := io.Copy(io.Discard, conn)
					backendBytes.Add(n)
				}(c)
			}
		}()

		topo := newFakeMeshTopology("100.64.0.2")
		selfPub := penlock.NodePublicBytes(topo.selfKey)
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		verifier := newPortShareStubVerifier(true)
		verifier.AllowCaller(aliceKey, mustUUIDv7(t))
		spec := PortShareSpec{ID: 1, Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{echoPort}}
		verifier.ApprovePortShare(zone, selfPub, spec)

		var srv *portShareServer
		tcpLn := newPipeTCPListener()
		srv = newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: selfPub,
			Verifier:       verifier,
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
			PingDisco:      topo.PingDisco,
			DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
				// Simulate revocation + SweepLocked mid-handshake while dialTCP runs.
				verifier.RevokeCaller(aliceKey)
				srv.SweepLocked(time.Now().Unix())
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		})
		srv.SetRoute(spec)
		if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(portshare.ComputeShareID(zone, "", "minecraft"), 0))
		c, err := tcpLn.DialFrom(aliceIP.String() + ":42000")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write(pre[:]); err != nil {
			t.Fatal(err)
		}
		var st [1]byte
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, st[:]); err != nil {
			t.Fatalf("read status: %v", err)
		}
		if st[0] != portshare.TCPStatusDenied {
			t.Fatalf("status = %#x, want 0x01 Denied (MUST NOT admit revoked peer with 0x00 OK)", st[0])
		}
		if got := srv.ActiveFlowsForShare("", "minecraft"); got != 0 {
			t.Fatalf("ActiveFlowsForShare = %d, want 0", got)
		}
		if backendBytes.Load() != 0 {
			t.Fatalf("backend received %d bytes, want 0", backendBytes.Load())
		}
	})

	t.Run("TCP_MidHandshake_ClosePeerFlows_DuringEnsureDirect", func(t *testing.T) {
		t.Parallel()
		echoPort, stopEcho := startLocalTCPEcho(t)
		defer stopEcho()

		topo := newFakeMeshTopology("100.64.0.2")
		selfPub := penlock.NodePublicBytes(topo.selfKey)
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		alicePub := penlock.NodePublicBytes(aliceKey)
		// Initially empty CurAddr so ensureDirectForTCP runs PingDisco.
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: ""})

		var srv *portShareServer
		tcpLn := newPipeTCPListener()
		srv = newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: selfPub,
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
			PingDisco: func(_ context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
				// Mid-warmup eviction via ClosePeerFlows MUST fence registration.
				srv.ClosePeerFlows(alicePub)
				return &ipnstate.PingResult{IP: ip.String(), Endpoint: "198.51.100.10:51820"}, nil
			},
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{echoPort}})
		if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(portshare.ComputeShareID(zone, "", "minecraft"), 0))
		c, err := tcpLn.DialFrom(aliceIP.String() + ":42001")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(pre[:])
		var st [1]byte
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, st[:]); err != nil {
			t.Fatalf("read status: %v", err)
		}
		if st[0] != portshare.TCPStatusDenied {
			t.Fatalf("status = %#x, want 0x01 Denied after mid-warmup ClosePeerFlows", st[0])
		}
	})

	t.Run("TCP_MidHandshake_SweepUnlockedSubPen_And_SetRoute", func(t *testing.T) {
		t.Parallel()
		echoPort, stopEcho := startLocalTCPEcho(t)
		t.Cleanup(stopEcho)
		echoPort2, stopEcho2 := startLocalTCPEcho(t)
		t.Cleanup(stopEcho2)

		for _, mode := range []string{"sweep_unlocked_subpen", "set_route_port_change"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				topo := newFakeMeshTopology("100.64.0.2")
				aliceIP := netip.MustParseAddr("100.64.0.10")
				aliceKey := key.NewNode().Public()
				topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

				var allowAlice atomic.Bool
				allowAlice.Store(true)
				hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					body := `{"subpens":[{"slug":"guild","members":[]}]}`
					if allowAlice.Load() {
						body = `{"subpens":[{"slug":"guild","members":[{"handle":"alice"}]}]}`
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				})}
				subCache := newUnlockedSubPenCache(zone, hc, time.Now, nil, func() bool { return true })
				if err := subCache.RefreshCoalesced(context.Background(), true); err != nil {
					t.Fatal(err)
				}

				var srv *portShareServer
				tcpLn := newPipeTCPListener()
				srv = newPortShareServer(context.Background(), portShareServerConfig{
					Zone:           zone,
					SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
					Lookup:         topo.Lookup,
					StatusFn:       topo.Status,
					SubPenCache:    subCache,
					DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if mode == "sweep_unlocked_subpen" {
							allowAlice.Store(false)
							_ = subCache.RefreshCoalesced(context.Background(), true)
							srv.SweepUnlockedSubPen()
						} else {
							srv.SetRoute(PortShareSpec{ID: 1, Name: "raid", SubPen: "guild", Proto: portshare.ProtoTCP, Ports: []uint16{echoPort2}})
						}
						var d net.Dialer
						return d.DialContext(ctx, network, addr)
					},
				})
				srv.SetRoute(PortShareSpec{ID: 1, Name: "raid", SubPen: "guild", Proto: portshare.ProtoTCP, Ports: []uint16{echoPort}})
				if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
					t.Fatal(err)
				}
				defer srv.Close()

				pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(portshare.ComputeShareID(zone, "guild", "raid"), 0))
				c, err := tcpLn.DialFrom(aliceIP.String() + ":42002")
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				_, _ = c.Write(pre[:])
				var st [1]byte
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := io.ReadFull(c, st[:]); err != nil {
					t.Fatalf("read status: %v", err)
				}
				if st[0] != portshare.TCPStatusDenied {
					t.Fatalf("%s: status = %#x, want 0x01 Denied", mode, st[0])
				}
			})
		}
	})

	t.Run("UDP_MidDial_SweepLocked_ClosePeerFlows_SetRoute", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"sweep_locked", "close_peer", "set_route"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				udpPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
				var backendPkts atomic.Int32
				go func() {
					buf := make([]byte, 2048)
					for {
						_, _, rerr := pc.ReadFromUDP(buf)
						if rerr != nil {
							return
						}
						backendPkts.Add(1)
					}
				}()

				topo := newFakeMeshTopology("100.64.0.2")
				selfPub := penlock.NodePublicBytes(topo.selfKey)
				aliceIP := netip.MustParseAddr("100.64.0.10")
				aliceKey := key.NewNode().Public()
				alicePub := penlock.NodePublicBytes(aliceKey)
				topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

				verifier := newPortShareStubVerifier(true)
				verifier.AllowCaller(aliceKey, mustUUIDv7(t))
				spec := PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}}
				verifier.ApprovePortShare(zone, selfPub, spec)

				budget := newPortShareBudget(16, 16, 1024)
				dialDone := make(chan struct{})
				var once sync.Once
				var srv *portShareServer
				wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
				srv = newPortShareServer(context.Background(), portShareServerConfig{
					Zone:           zone,
					SelfNodePubKey: selfPub,
					Verifier:       verifier,
					Lookup:         topo.Lookup,
					StatusFn:       topo.Status,
					Budget:         budget,
					DialUDP: func(port uint16) (net.Conn, error) {
						defer once.Do(func() { close(dialDone) })
						switch mode {
						case "sweep_locked":
							verifier.RevokeCaller(aliceKey)
							srv.SweepLocked(time.Now().Unix())
						case "close_peer":
							srv.ClosePeerFlows(alicePub)
						case "set_route":
							mut := spec.Clone()
							mut.AllowFragmentedUDP = true
							srv.SetRoute(mut)
						}
						return net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
					},
				})
				srv.SetRoute(spec)
				if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
					t.Fatal(err)
				}
				defer srv.Close()

				sid := portshare.ComputeShareID(zone, "", "valheim")
				pkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 7), []byte("stale-udp"), false)
				wgUDP.Inject(aliceIP.String()+":55000", pkt)

				select {
				case <-dialDone:
				case <-time.After(2 * time.Second):
					t.Fatal("timed out waiting for DialUDP")
				}
				// Wait briefly for forwardUDPPacket to finish fencing and releasing budget.
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					u, _ := budget.Counts()
					if u == 0 && srv.ActiveFlowsForShare("", "valheim") == 0 {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				u, _ := budget.Counts()
				if u != 0 || srv.ActiveFlowsForShare("", "valheim") != 0 {
					t.Fatalf("%s: leaked UDP flow/budget: budget=%d active=%d", mode, u, srv.ActiveFlowsForShare("", "valheim"))
				}
				time.Sleep(40 * time.Millisecond)
				if backendPkts.Load() != 0 {
					t.Fatalf("%s: backend received %d stale UDP datagrams, want 0", mode, backendPkts.Load())
				}
			})
		}
	})
}

// ---------------------------------------------------------------------------
// GS-HIGH-09: Per-nodePub singleflight + 5s cooldown for TCP direct warm-up
// ---------------------------------------------------------------------------

func TestGS_HIGH_09_TCPDirectWarmupSingleflightAndCooldown(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	echoPort, stopEcho := startLocalTCPEcho(t)
	defer stopEcho()

	topo := newFakeMeshTopology("100.64.0.2")
	relayedIP := netip.MustParseAddr("100.64.0.15")
	relayedKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: relayedIP, Key: relayedKey, Handle: "bob", CurAddr: ""})

	var pingCalls atomic.Int32
	pingGate := make(chan struct{})
	pingEntered := make(chan struct{}, 1)
	topo.pingFn = func(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
		pingCalls.Add(1)
		select {
		case pingEntered <- struct{}{}:
		default:
		}
		select {
		case <-pingGate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &ipnstate.PingResult{IP: ip.String(), DERPRegionID: 1}, nil
	}

	var clockMu sync.Mutex
	curNow := time.Unix(1750000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	tcpLn := newPipeTCPListener()
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:                zone,
		SelfNodePubKey:      penlock.NodePublicBytes(topo.selfKey),
		Lookup:              topo.Lookup,
		StatusFn:            topo.Status,
		PingDisco:           topo.PingDisco,
		Now:                 nowFn,
		DirectWarmupTimeout: 120 * time.Millisecond,
		DirectWarmupStep:    40 * time.Millisecond,
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{echoPort}})
	if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(portshare.ComputeShareID(zone, "", "minecraft"), 0))
	const concurrency = 16
	statuses := make([]byte, concurrency)
	errs := make([]error, concurrency)
	var wg sync.WaitGroup
	for i := range concurrency {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := tcpLn.DialFrom(fmt.Sprintf("%s:%d", relayedIP.String(), 45000+idx))
			if err != nil {
				errs[idx] = err
				return
			}
			defer c.Close()
			if _, err := c.Write(pre[:]); err != nil {
				errs[idx] = err
				return
			}
			var st [1]byte
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(c, st[:]); err != nil {
				errs[idx] = err
				return
			}
			statuses[idx] = st[0]
		}(i)
	}

	// Wait until the singleflight leader enters PingDisco, give followers a moment to coalesce, then release.
	select {
	case <-pingEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PingDisco leader")
	}
	time.Sleep(40 * time.Millisecond)
	close(pingGate)
	wg.Wait()

	for i := range concurrency {
		if errs[i] != nil || statuses[i] != portshare.TCPStatusDirectRequired {
			t.Fatalf("conn %d: status=%#x err=%v, want 0x03 DirectRequired", i, statuses[i], errs[i])
		}
	}
	if got := pingCalls.Load(); got != 1 {
		t.Fatalf("PingDisco called %d times for %d concurrent relayed conns, want exactly 1", got, concurrency)
	}
	if got := topo.lookups.Load(); got > concurrency {
		t.Fatalf("Lookup called %d times for %d connections, want <= %d (at most 1 per conn)", got, concurrency, concurrency)
	}

	// Within 5s cooldown: 4 more relayed connections trigger ZERO additional PingDisco calls!
	for i := range 4 {
		c, err := tcpLn.DialFrom(fmt.Sprintf("%s:%d", relayedIP.String(), 46000+i))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(pre[:])
		var st [1]byte
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = io.ReadFull(c, st[:])
		_ = c.Close()
		if err != nil || st[0] != portshare.TCPStatusDirectRequired {
			t.Fatalf("cooldown conn %d: (%#x, %v), want 0x03", i, st[0], err)
		}
	}
	if got := pingCalls.Load(); got != 1 {
		t.Fatalf("PingDisco called %d times during 5s cooldown, want still 1", got)
	}

	// Waiting caller with canceled context exits immediately without leaking/starving singleflight.
	clockMu.Lock()
	curNow = curNow.Add(portShareDirectWarmupCooldown + time.Second)
	clockMu.Unlock()
	block2 := make(chan struct{})
	entered2 := make(chan struct{}, 1)
	topo.pingFn = func(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
		pingCalls.Add(1)
		select {
		case entered2 <- struct{}{}:
		default:
		}
		select {
		case <-block2:
			return &ipnstate.PingResult{IP: ip.String(), Endpoint: "198.51.100.15:51820"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	peer := portSharePeerAuth{Allowed: true, RemoteIP: relayedIP, NodePub: penlock.NodePublicBytes(relayedKey)}
	leaderDone := make(chan bool, 1)
	go func() {
		leaderDone <- srv.ensureDirectForTCP(context.Background(), relayedIP, peer)
	}()
	<-entered2
	waitCtx, waitCancel := context.WithCancel(context.Background())
	waitCancel()
	if srv.ensureDirectForTCP(waitCtx, relayedIP, peer) {
		t.Fatal("canceled waiter must return false immediately")
	}
	close(block2)
	if !<-leaderDone {
		t.Fatal("expected singleflight leader to succeed after follower canceled")
	}
}

// ---------------------------------------------------------------------------
// GS-HIGH-10 & GS-LOW-05: WatchNetmapChanges patches/profiles, rebindUDP retry,
// non-blocking sweepNetmapPeers & unlocked handle rename eviction
// ---------------------------------------------------------------------------

func TestGS_HIGH_10_And_LOW_05_WatchNetmapAndNonBlockingSweep(t *testing.T) {
	t.Parallel()

	t.Run("NotifyToNetmapEvents_PeerChangedPatch_UserProfiles_SelfChange", func(t *testing.T) {
		t.Parallel()
		// PeerChangedPatch triggers PeersChanged: true.
		evPatch := notifyToNetmapEvents(ipn.Notify{
			PeerChangedPatch: []*tailcfg.PeerChange{{NodeID: 42}},
		}, nil)
		if len(evPatch) != 1 || !evPatch[0].PeersChanged {
			t.Fatalf("PeerChangedPatch events = %+v, want 1 PeersChanged event", evPatch)
		}

		// UserProfiles triggers PeersChanged: true.
		up := tailcfg.UserProfile{ID: 7, LoginName: "alice-renamed@"}
		evProfile := notifyToNetmapEvents(ipn.Notify{
			UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{7: up.View()},
		}, nil)
		if len(evProfile) != 1 || !evProfile[0].PeersChanged {
			t.Fatalf("UserProfiles events = %+v, want 1 PeersChanged event", evProfile)
		}

		// SelfChange emits NewSelfV4 EVERY time (even with repeated same IP for GS-LOW-05 retry).
		selfIP := netip.MustParseAddr("100.64.0.9")
		node := &tailcfg.Node{Addresses: []netip.Prefix{netip.PrefixFrom(selfIP, 32)}}
		var updated []netip.Addr
		for i := range 2 {
			evs := notifyToNetmapEvents(ipn.Notify{SelfChange: node}, func(ip netip.Addr) {
				updated = append(updated, ip)
			})
			if len(evs) != 1 || evs[0].NewSelfV4 != selfIP {
				t.Fatalf("SelfChange #%d events = %+v, want NewSelfV4=%v", i+1, evs, selfIP)
			}
		}
		if len(updated) != 2 {
			t.Fatalf("expected updateSelf called twice, got %d", len(updated))
		}
	})

	t.Run("RebindUDP_RetriesAfterInitialListenError", func(t *testing.T) {
		t.Parallel()
		const zone = "alpha.pens.example.test"
		udpPort, stopUDP := startLocalUDPEcho(t)
		defer stopUDP()

		topo := newFakeMeshTopology("100.64.0.2")
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		newIP := netip.MustParseAddr("100.64.0.9")
		newPC := newFakeMeshPacketConn("100.64.0.9:41646")
		var listenAttempts atomic.Int32
		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
			ListenUDP: func(ip netip.Addr) (net.PacketConn, error) {
				if ip != newIP {
					return nil, errors.New("unexpected IP")
				}
				if listenAttempts.Add(1) == 1 {
					return nil, errors.New("transient bind failure")
				}
				return newPC, nil
			},
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
		oldPC := newFakeMeshPacketConn("100.64.0.2:41646")
		if err := srv.Start(nil, oldPC, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		// First event fails to bind newIP -> selfV4 remains 100.64.0.2.
		srv.HandleNetmapEvent(netmapChangeEvent{NewSelfV4: newIP})
		if listenAttempts.Load() != 1 {
			t.Fatalf("listenAttempts = %d, want 1", listenAttempts.Load())
		}
		// Second event with the SAME newIP retries and succeeds!
		srv.HandleNetmapEvent(netmapChangeEvent{NewSelfV4: newIP})
		if listenAttempts.Load() != 2 {
			t.Fatalf("listenAttempts = %d, want 2 (retry after initial error)", listenAttempts.Load())
		}
		// Third event with same newIP is deduplicated against bound selfV4!
		srv.HandleNetmapEvent(netmapChangeEvent{NewSelfV4: newIP})
		if listenAttempts.Load() != 2 {
			t.Fatalf("listenAttempts = %d, want still 2 after successful bind", listenAttempts.Load())
		}

		// Verify UDP traffic flows on the newly bound PacketConn.
		sid := portshare.ComputeShareID(zone, "", "valheim")
		pkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 1), []byte("after-retry"), false)
		newPC.Inject(aliceIP.String()+":55001", pkt)
		d, ok := newPC.Recv(2 * time.Second)
		if !ok || string(d.data[portshare.HeaderSize:]) != "after-retry" {
			t.Fatalf("rebound UDP recv = (%v, %q), want after-retry", ok, string(d.data))
		}
	})

	t.Run("SweepNetmapPeers_UnlockedHandleRenameEviction", func(t *testing.T) {
		t.Parallel()
		const zone = "alpha.pens.example.test"
		tcpPort, stopTCP := startLocalTCPEcho(t)
		defer stopTCP()
		udpPort, stopUDP := startLocalUDPEcho(t)
		defer stopUDP()

		topo := newFakeMeshTopology("100.64.0.2")
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		tcpLn := newPipeTCPListener()
		wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "mc", Proto: portshare.ProtoTCP, Ports: []uint16{tcpPort}})
		srv.SetRoute(PortShareSpec{ID: 2, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
		if err := srv.Start(tcpLn, wgUDP, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		// Open active TCP + UDP flows as "alice".
		mcPre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(portshare.ComputeShareID(zone, "", "mc"), 0))
		tcpConn, err := tcpLn.DialFrom(aliceIP.String() + ":43000")
		if err != nil {
			t.Fatal(err)
		}
		defer tcpConn.Close()
		_, _ = tcpConn.Write(mcPre[:])
		var st [1]byte
		if _, err := io.ReadFull(tcpConn, st[:]); err != nil || st[0] != portshare.TCPStatusOK {
			t.Fatalf("TCP open = (%#x, %v), want 0x00 OK", st[0], err)
		}

		valID := portshare.ComputeShareID(zone, "", "valheim")
		udpPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(valID, 0, 1), []byte("hi"), false)
		wgUDP.Inject(aliceIP.String()+":55002", udpPkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected initial UDP echo")
		}

		// Rename Alice's UserProfile handle from "alice" -> "alice-new" and fire netmap event!
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice-new", CurAddr: "198.51.100.10:51820"})
		srv.HandleNetmapEvent(netmapChangeEvent{PeersChanged: true})

		// Both TCP and UDP flows MUST be evicted immediately.
		_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if _, rerr := tcpConn.Read(b[:]); rerr == nil {
			t.Fatal("expected Alice TCP flow terminated on unlocked handle rename")
		}
		if got := srv.ActiveFlowsForShare("", "valheim"); got != 0 {
			t.Fatalf("expected Alice UDP flow evicted on unlocked handle rename, got %d", got)
		}
	})

	t.Run("SweepNetmapPeers_DoesNotHoldUDPMuAcrossSlowLookup", func(t *testing.T) {
		t.Parallel()
		const zone = "alpha.pens.example.test"
		udpPort, stopUDP := startLocalUDPEcho(t)
		defer stopUDP()

		topo := newFakeMeshTopology("100.64.0.2")
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		var stallLookup atomic.Bool
		lookupEntered := make(chan struct{}, 1)
		releaseLookup := make(chan struct{})
		lookupFn := func(ctx context.Context, addr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			if stallLookup.Load() {
				select {
				case lookupEntered <- struct{}{}:
				default:
				}
				select {
				case <-releaseLookup:
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				}
			}
			return topo.Lookup(ctx, addr)
		}

		wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
			Lookup:         lookupFn,
			StatusFn:       nil, // force sweepNetmapPeers to fall back to Lookup
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
		if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		valID := portshare.ComputeShareID(zone, "", "valheim")
		udpPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(valID, 0, 1), []byte("hello"), false)
		wgUDP.Inject(aliceIP.String()+":55003", udpPkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected initial UDP echo")
		}

		stallLookup.Store(true)
		sweepDone := make(chan int, 1)
		go func() {
			sweepDone <- srv.sweepNetmapPeers(nil)
		}()

		select {
		case <-lookupEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for sweepNetmapPeers to enter Lookup")
		}

		// While Lookup is blocked inside sweepNetmapPeers, s.udpMu MUST NOT be held!
		lockOK := make(chan struct{})
		go func() {
			_ = srv.ActiveFlowsForShare("", "valheim")
			close(lockOK)
		}()
		select {
		case <-lockOK:
		case <-time.After(300 * time.Millisecond):
			close(releaseLookup)
			t.Fatal("s.udpMu was held across blocking s.lookup IPC inside sweepNetmapPeers")
		}

		close(releaseLookup)
		<-sweepDone
	})
}

// ---------------------------------------------------------------------------
// GS-MED-05: hostd blocks console.addr/dashboard.addr and fails closed on corrupt/symlink
// ---------------------------------------------------------------------------

func TestGS_MED_05_HostdInternalPortsStrictAndConsoleDashboardAddr(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	root := t.TempDir()
	hostsBase := filepath.Join(root, "custom-hosts")
	cfgBase := filepath.Join(root, "custom-config")
	if err := os.MkdirAll(cfgBase, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := state.WriteLoopbackAddrFile(filepath.Join(cfgBase, state.ConsoleAddrFilename), "127.0.0.1:44111"); err != nil {
		t.Fatal(err)
	}
	if err := state.WriteLoopbackAddrFile(filepath.Join(cfgBase, state.DashboardAddrFilename), "127.0.0.1:44222"); err != nil {
		t.Fatal(err)
	}
	if err := SavePenConfig(hostsBase, &PenConfig{
		Version:     PenConfigVersion,
		Zone:        zone,
		LoginServer: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}

	topo := newFakeMeshTopology("100.64.0.2")
	var nextID atomic.Int64
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/port-shares" && r.Body != nil {
			var req penapi.CreatePortShareReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			body, _ := json.Marshal(map[string]any{
				"port_share": penapi.PortShareDTO{ID: nextID.Add(1), Name: req.Name, Proto: req.Proto, Ports: req.Ports},
			})
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{}`)),
		}, nil
	})}
	rt := &portShareFakeRuntime{
		zone:     zone,
		hc:       hc,
		verifier: newPortShareStubVerifier(false),
		topo:     topo,
		tcpLn:    newPipeTCPListener(),
		udpPC:    newFakeMeshPacketConn("100.64.0.2:41646"),
	}

	d, err := NewDaemon(DaemonConfig{
		HostsBase:  hostsBase,
		ConfigBase: cfgBase,
		OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: func(share.ACMEConfig) (HostCertHandle, error) {
			return &stubHostCert{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	// 1. Both console.addr (44111) and dashboard.addr (44222) ports MUST be refused.
	for _, tc := range []struct {
		name string
		port uint16
	}{
		{"console-port", 44111},
		{"dashboard-port", 44222},
	} {
		if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
			Name:  tc.name,
			Proto: portshare.ProtoTCP,
			Ports: []uint16{tc.port},
		}); !errors.Is(err, portshare.ErrPortInternal) {
			t.Fatalf("EnsurePortShare(%s:%d) err = %v, want ErrPortInternal", tc.name, tc.port, err)
		}
	}

	// 2. Corrupt console.addr MUST fail closed even for a normal game port (25565).
	consoleAddrPath := filepath.Join(cfgBase, state.ConsoleAddrFilename)
	if err := os.WriteFile(consoleAddrPath, []byte("not-a-loopback-addr\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "minecraft",
		Proto: portshare.ProtoTCP,
		Ports: []uint16{25565},
	}); err == nil {
		t.Fatal("EnsurePortShare succeeded with corrupt console.addr; expected fail-closed error")
	}

	// 3. Symlinked dashboard.addr MUST fail closed too.
	state.RemoveLoopbackAddrFile(consoleAddrPath)
	dashAddrPath := filepath.Join(cfgBase, state.DashboardAddrFilename)
	_ = os.Remove(dashAddrPath)
	targetFile := filepath.Join(root, "real.addr")
	if err := os.WriteFile(targetFile, []byte("127.0.0.1:44222\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, dashAddrPath); err != nil {
		t.Fatal(err)
	}
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "minecraft",
		Proto: portshare.ProtoTCP,
		Ports: []uint16{25565},
	}); err == nil {
		t.Fatal("EnsurePortShare succeeded with symlinked dashboard.addr; expected fail-closed error")
	}
}

// ---------------------------------------------------------------------------
// GS-MED-06: TCP auth-before-route-lookup & per-(nodePub, shareID) sync cooldown
// ---------------------------------------------------------------------------

func TestGS_MED_06_TCPAuthBeforeRouteLookupAndSubPenSyncCooldown(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	echoPort, stopEcho := startLocalTCPEcho(t)
	defer stopEcho()

	topo := newFakeMeshTopology("100.64.0.2")
	selfPub := penlock.NodePublicBytes(topo.selfKey)

	taggedIP := netip.MustParseAddr("100.64.0.20")
	taggedKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      taggedIP,
		Key:     taggedKey,
		Handle:  "",
		CurAddr: "198.51.100.20:51820",
		Tags:    []string{"tag:server"},
	})

	bobIP := netip.MustParseAddr("100.64.0.21")
	bobKey := key.NewNode().Public()
	bobUID := mustUUIDv7(t)
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      bobIP,
		Key:     bobKey,
		Handle:  "bob",
		CurAddr: "198.51.100.21:51820",
	})

	verifier := newPortShareStubVerifier(true)
	verifier.AllowCaller(bobKey, bobUID)
	// Bob is NOT a member of "secret-guild".
	verifier.SetSubPenMember("secret-guild", mustUUIDv7(t), true)

	subSpec := PortShareSpec{
		ID:     1,
		Name:   "raid",
		SubPen: "secret-guild",
		Proto:  portshare.ProtoUDP, // UDP-only to also verify auth runs before AllowTCP/PortIdx!
		Ports:  []uint16{echoPort},
	}
	verifier.ApprovePortShare(zone, selfPub, subSpec)

	var syncCalls atomic.Int32
	var clockMu sync.Mutex
	curNow := time.Unix(1750000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	// On-demand sync gate that would allow sync every 1s if not throttled by per-(nodePub, shareID) 10s cooldown.
	syncGate := share.NewPenLockOnDemandSyncGate(func(context.Context) error {
		syncCalls.Add(1)
		return nil
	}, func() time.Time {
		// Advance gate clock artificially on every check so ONLY portShareServer's per-(nodePub, shareID) cooldown gates repeats!
		return time.Unix(1750000000+int64(syncCalls.Load())*120, 0)
	})

	tcpLn := newPipeTCPListener()
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:           zone,
		SelfNodePubKey: selfPub,
		Verifier:       verifier,
		Lookup:         topo.Lookup,
		StatusFn:       topo.Status,
		OnDemandSync:   syncGate,
		Now:            nowFn,
	})
	srv.SetRoute(subSpec)
	if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sendTCP := func(ip netip.Addr, sid [portshare.ShareIDSize]byte, portIdx uint8) byte {
		c, err := tcpLn.DialFrom(ip.String() + ":44000")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(sid, portIdx))
		_, _ = c.Write(pre[:])
		var st [1]byte
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, st[:]); err != nil {
			t.Fatalf("read status: %v", err)
		}
		return st[0]
	}

	// 1. Tagged caller probing a NON-EXISTENT ShareID MUST still hit authenticatePeerLive (lookup) BEFORE lookupRoute!
	beforeLookups := topo.lookups.Load()
	unknownSID := portshare.ComputeShareID(zone, "", "nonexistent-share")
	if st := sendTCP(taggedIP, unknownSID, 0); st != portshare.TCPStatusDenied {
		t.Fatalf("tagged caller status = %#x, want 0x01", st)
	}
	if topo.lookups.Load() <= beforeLookups {
		t.Fatal("expected authenticatePeerLive (Lookup) to run BEFORE route lookup for tagged caller")
	}

	// 2. Unauthorized Bob repeatedly probing UDP-only sub-pen share (even with out-of-bounds PortIdx=3)
	// MUST hit authorizeShareForPeer before AllowTCP/PortIdx AND trigger onDemandSync AT MOST ONCE in 10s!
	subSID := portshare.ComputeShareID(zone, "secret-guild", "raid")
	for i := range 6 {
		if st := sendTCP(bobIP, subSID, uint8(i%4)); st != portshare.TCPStatusDenied {
			t.Fatalf("bob probe %d status = %#x, want 0x01", i, st)
		}
	}
	if got := syncCalls.Load(); got != 1 {
		t.Fatalf("onDemandSync called %d times on 6 repeated ErrSubPenAccessDenied probes, want exactly 1", got)
	}
}

// ---------------------------------------------------------------------------
// GS-MED-07: PeerRelay != "" rejected + bounded async UDP PingDisco nudge
// ---------------------------------------------------------------------------

func TestGS_MED_07_PeerRelayRejectedAndAsyncUDPDirectNudge(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	topo := newFakeMeshTopology("100.64.0.2")
	peerRelayIP := netip.MustParseAddr("100.64.0.30")
	peerRelayKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:        peerRelayIP,
		Key:       peerRelayKey,
		Handle:    "relayed-peer",
		CurAddr:   "198.51.100.30:51820",  // non-empty CurAddr...
		PeerRelay: "203.0.113.99:40000:1", // ...but PeerRelay != "" MUST be treated as non-direct!
	})

	// 1. Verify peerCurAddrFromStatus rejects PeerRelay != "".
	stSnap := topo.StatusSnapshot()
	curAddr, found := peerCurAddrFromStatus(stSnap, peerRelayIP, penlock.NodePublicBytes(peerRelayKey))
	if !found || curAddr != "" {
		t.Fatalf("peerCurAddrFromStatus with PeerRelay != '' = (%q, %v), want ('', true)", curAddr, found)
	}

	// 2. Idle asymmetric UDP peer with CurAddr == "": packet 1 dropped + triggers 1 bounded async PingDisco nudge;
	// direct pong clears relayed authCache entry so packet 2 succeeds immediately without waiting 3s/180s!
	aliceIP := netip.MustParseAddr("100.64.0.31")
	aliceKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      aliceIP,
		Key:     aliceKey,
		Handle:  "alice",
		CurAddr: "", // initially empty CurAddr (e.g. >45s idle WG session)
	})

	var pingCalls atomic.Int32
	nudgeDone := make(chan struct{}, 4)
	topo.pingFn = func(_ context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
		pingCalls.Add(1)
		if ip == aliceIP {
			// Simulate magicsock upgrading CurAddr on direct disco pong.
			topo.SetCurAddr(aliceIP, "198.51.100.31:51820")
			select {
			case nudgeDone <- struct{}{}:
			default:
			}
			return &ipnstate.PingResult{IP: ip.String(), Endpoint: "198.51.100.31:51820", DERPRegionID: 0}, nil
		}
		return &ipnstate.PingResult{IP: ip.String(), DERPRegionID: 1}, nil
	}

	var clockMu sync.Mutex
	curNow := time.Unix(1750000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:           zone,
		SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
		Lookup:         topo.Lookup,
		StatusFn:       topo.Status,
		PingDisco:      topo.PingDisco,
		Now:            nowFn,
		AuthCacheTTL:   30 * time.Second, // deliberately long TTL to prove nudge invalidated cache immediately!
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sid := portshare.ComputeShareID(zone, "", "valheim")

	// PeerRelay peer datagram is dropped (no echo).
	relayPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 1), []byte("via-peer-relay"), false)
	wgUDP.Inject(peerRelayIP.String()+":55100", relayPkt)
	if _, ok := wgUDP.Recv(120 * time.Millisecond); ok {
		t.Fatal("PeerRelay UDP peer MUST be rejected under §3.5 Direct-Only")
	}

	// Alice packet 1 is dropped (strict §3.5), triggers async PingDisco nudge.
	p1, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 2), []byte("pkt1-dropped"), false)
	wgUDP.Inject(aliceIP.String()+":55101", p1)
	select {
	case <-nudgeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async UDP PingDisco nudge")
	}
	// Wait briefly for ClearRelayedIP to run right after pingFn returns.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, hit := srv.authCache.Get(aliceIP); !hit {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, hit := srv.authCache.Get(aliceIP); hit {
		t.Fatal("expected direct pong to clear relayed authCache entry for aliceIP")
	}
	if _, ok := wgUDP.Recv(60 * time.Millisecond); ok {
		t.Fatal("packet 1 must remain dropped while CurAddr was empty")
	}

	// Alice packet 2 (WITHOUT advancing clock past 30s AuthCacheTTL!) now succeeds immediately!
	p2, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 2), []byte("pkt2-direct"), false)
	wgUDP.Inject(aliceIP.String()+":55101", p2)
	d, ok := wgUDP.Recv(2 * time.Second)
	if !ok || string(d.data[portshare.HeaderSize:]) != "pkt2-direct" {
		t.Fatalf("packet 2 after direct nudge = (%v, %q), want pkt2-direct", ok, string(d.data))
	}

	// Verify cooldown on failing PingDisco nudges for peerRelayIP (1 call per 5s even after cache expires).
	beforeRelayPings := pingCalls.Load()
	srv.authCache.InvalidateIP(peerRelayIP)
	wgUDP.Inject(peerRelayIP.String()+":55100", relayPkt)
	time.Sleep(60 * time.Millisecond)
	if pingCalls.Load() != beforeRelayPings {
		t.Fatalf("expected cooldown to suppress extra PingDisco for peerRelayIP; delta=%d", pingCalls.Load()-beforeRelayPings)
	}
}

// ---------------------------------------------------------------------------
// GS-MED-08: checkActiveDirectPaths evicts toEvict BEFORE blocking toPing
// ---------------------------------------------------------------------------

func TestGS_MED_08_CheckActiveDirectPathsEvictsBeforeBlockingPing(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	bobIP := netip.MustParseAddr("100.64.0.11")
	bobKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})
	topo.SetPeer(fakeMeshPeerRecord{IP: bobIP, Key: bobKey, Handle: "bob", CurAddr: "198.51.100.11:51820"})

	pingStarted := make(chan netip.Addr, 4)
	releasePing := make(chan struct{})
	topo.pingFn = func(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
		pingStarted <- ip
		select {
		case <-releasePing:
			return &ipnstate.PingResult{IP: ip.String(), DERPRegionID: 1}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:                zone,
		SelfNodePubKey:      penlock.NodePublicBytes(topo.selfKey),
		Lookup:              topo.Lookup,
		StatusFn:            topo.Status,
		PingDisco:           topo.PingDisco,
		DirectCheckInterval: 600 * time.Millisecond, // tickBudget = 200ms
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sid := portshare.ComputeShareID(zone, "", "valheim")
	for _, peer := range []struct {
		ip netip.Addr
		id uint32
	}{{aliceIP, 1}, {bobIP, 2}} {
		pkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, peer.id), []byte("hi"), false)
		wgUDP.Inject(peer.ip.String()+":55200", pkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatalf("expected echo for %v", peer.ip)
		}
	}
	if got := srv.ActiveFlowsForShare("", "valheim"); got != 2 {
		t.Fatalf("active flows = %d, want 2", got)
	}

	// Alice disappears (IP removed -> in toEvict!); Bob drops to relayed (in toPing!).
	topo.RemovePeer(aliceIP)
	topo.SetCurAddr(bobIP, "")

	start := time.Now()
	done := make(chan int, 1)
	go func() {
		done <- srv.checkActiveDirectPaths()
	}()

	// As soon as Bob's PingDisco starts, Alice MUST ALREADY BE EVICTED!
	select {
	case gotIP := <-pingStarted:
		if gotIP != bobIP {
			t.Fatalf("pinged %v, want bobIP %v", gotIP, bobIP)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Bob PingDisco")
	}

	if got := srv.ActiveFlowsForShare("", "valheim"); got != 1 {
		close(releasePing)
		t.Fatalf("Alice was NOT evicted before Bob's blocking PingDisco; active flows = %d, want 1", got)
	}

	// Do NOT release releasePing: verify tickBudget (200ms) cancels slow ping promptly!
	select {
	case evicted := <-done:
		if evicted != 1 {
			t.Fatalf("evicted = %d, want 1", evicted)
		}
		if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
			t.Fatalf("checkActiveDirectPaths took %v, expected <= tickBudget (~200ms)", elapsed)
		}
	case <-time.After(2 * time.Second):
		close(releasePing)
		t.Fatal("checkActiveDirectPaths did not enforce per-tick ping deadline")
	}
}

// ---------------------------------------------------------------------------
// GS-MED-09: Unlocked sub-pen 503 preserves healthy parent-pen UDP authCache
// ---------------------------------------------------------------------------

func TestGS_MED_09_UnlockedSubPen503PreservesParentPenAuthCache(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	parentPort, stopParent := startLocalUDPEcho(t)
	defer stopParent()
	subPort, stopSub := startLocalUDPEcho(t)
	defer stopSub()

	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	bobIP := netip.MustParseAddr("100.64.0.11")
	bobKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})
	topo.SetPeer(fakeMeshPeerRecord{IP: bobIP, Key: bobKey, Handle: "bob", CurAddr: "198.51.100.11:51820"})

	var clockMu sync.Mutex
	curNow := time.Unix(1750000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	// Control always returns 503 (cold-start unlocked sub-pen outage).
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":"down"}`)),
		}, nil
	})}

	var sweepCount atomic.Int32
	var srv *portShareServer
	subCache := newUnlockedSubPenCache(zone, hc, nowFn, func() {
		sweepCount.Add(1)
		if srv != nil {
			srv.SweepUnlockedSubPen()
		}
	}, func() bool { return true })

	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv = newPortShareServer(context.Background(), portShareServerConfig{
		Zone:           zone,
		SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
		Lookup:         topo.Lookup,
		StatusFn:       topo.Status,
		SubPenCache:    subCache,
		Now:            nowFn,
		AuthCacheTTL:   60 * time.Second,
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "minecraft", Proto: portshare.ProtoUDP, Ports: []uint16{parentPort}})
	srv.SetRoute(PortShareSpec{ID: 2, Name: "raid", SubPen: "guild", Proto: portshare.ProtoUDP, Ports: []uint16{subPort}})
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	parentSID := portshare.ComputeShareID(zone, "", "minecraft")
	subSID := portshare.ComputeShareID(zone, "guild", "raid")

	// 1. Warm up parent-pen player Alice's authCache + parent share verdict + UDP flow.
	alicePkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(parentSID, 0, 1), []byte("alice-warm"), false)
	wgUDP.Inject(aliceIP.String()+":55300", alicePkt)
	if d, ok := wgUDP.Recv(2 * time.Second); !ok || string(d.data[portshare.HeaderSize:]) != "alice-warm" {
		t.Fatalf("alice warmup recv = (%v, %q)", ok, string(d.data))
	}

	// 2. Bob hammers the broken unlocked sub-pen share with 10 UDP packets (all fail closed 503).
	bobPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(subSID, 0, 1), []byte("bob-subpen"), false)
	for range 10 {
		wgUDP.Inject(bobIP.String()+":55301", bobPkt)
	}
	// Give async auth workers time to process Bob's probes.
	time.Sleep(100 * time.Millisecond)
	if _, ok := wgUDP.Recv(60 * time.Millisecond); ok {
		t.Fatal("Bob's unlocked sub-pen probes MUST fail closed under 503")
	}
	if got := sweepCount.Load(); got != 1 {
		t.Fatalf("onSweep invoked %d times during 503 storm, want at most 1 (latched)", got)
	}

	// 3. Record lookup count, then send 10 more parent-pen UDP packets from Alice -> ZERO extra Lookups!
	lookupsBeforeAlice := topo.lookups.Load()
	for i := range 10 {
		msg := fmt.Sprintf("alice-hot-%d", i)
		p, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(parentSID, 0, 1), []byte(msg), false)
		wgUDP.Inject(aliceIP.String()+":55300", p)
		d, ok := wgUDP.Recv(2 * time.Second)
		if !ok || string(d.data[portshare.HeaderSize:]) != msg {
			t.Fatalf("alice hot packet %d = (%v, %q), want %q", i, ok, string(d.data), msg)
		}
	}
	if delta := topo.lookups.Load() - lookupsBeforeAlice; delta != 0 {
		t.Fatalf("parent-pen player Alice triggered %d extra Lookups after sub-pen 503 sweep; want 0 (hot authCache)", delta)
	}
}

// ---------------------------------------------------------------------------
// GS-MED-10: EnsurePortShare rejects spoofed/colliding control dto.Name
// ---------------------------------------------------------------------------

func TestGS_MED_10_EnsurePortShareRejectsSpoofedControlName(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	hostsBase := filepath.Join(t.TempDir(), "hogman-hosts")
	if err := SavePenConfig(hostsBase, &PenConfig{
		Version:     PenConfigVersion,
		Zone:        zone,
		LoginServer: "https://control.example.test",
		PenLocked:   true,
	}); err != nil {
		t.Fatal(err)
	}

	topo := newFakeMeshTopology("100.64.0.2")
	verifier := newPortShareStubVerifier(true)
	verifier.SetSubPenMember("game-night", mustUUIDv7(t), true)

	var (
		mu           sync.Mutex
		nextID       int64
		overrideName string
		deletedIDs   []int64
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/port-shares":
			var req penapi.CreatePortShareReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			nextID++
			id := nextID
			retName := req.Name
			if overrideName != "" {
				retName = overrideName
			}
			mu.Unlock()
			body, _ := json.Marshal(map[string]any{
				"port_share": penapi.PortShareDTO{
					ID:     id,
					Name:   retName,
					SubPen: req.SubPen,
					Proto:  req.Proto,
					Ports:  req.Ports,
				},
			})
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/port-shares/"):
			idStr := strings.TrimPrefix(r.URL.Path, "/api/port-shares/")
			id, _ := strconv.ParseInt(idStr, 10, 64)
			mu.Lock()
			deletedIDs = append(deletedIDs, id)
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		default:
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
		}
	})}

	rt := &portShareFakeRuntime{
		zone:     zone,
		hc:       hc,
		verifier: verifier,
		topo:     topo,
		tcpLn:    newPipeTCPListener(),
		udpPC:    newFakeMeshPacketConn("100.64.0.2:41646"),
	}
	d, err := NewDaemon(DaemonConfig{
		HostsBase: hostsBase,
		OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: func(share.ACMEConfig) (HostCertHandle, error) {
			return &stubHostCert{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	// Seed an existing legitimate "valheim" share (port 2456) and "mc.bob" share (port 25565).
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
	}); err != nil {
		t.Fatalf("seed valheim: %v", err)
	}
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name: "mc.bob", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
	}); err != nil {
		t.Fatalf("seed mc.bob: %v", err)
	}

	// 1. Control spoofs arbitrary unrelated rename ("valheim") -> MUST reject & rollback!
	mu.Lock()
	overrideName = "valheim"
	mu.Unlock()
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
	}); !errors.Is(err, ErrInvalidPortShareSpec) {
		t.Fatalf("spoofed dto.Name='valheim' err = %v, want ErrInvalidPortShareSpec", err)
	}

	// 2. Control spoofs sub-pen collision ("minecraft.game-night") -> MUST reject & rollback!
	mu.Lock()
	overrideName = "minecraft.game-night"
	mu.Unlock()
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
	}); !errors.Is(err, ErrInvalidPortShareSpec) {
		t.Fatalf("spoofed dto.Name='minecraft.game-night' err = %v, want ErrInvalidPortShareSpec", err)
	}

	// 3. Control returns delegated suffix colliding with distinct existing "mc.bob" -> MUST reject!
	mu.Lock()
	overrideName = "mc.bob"
	mu.Unlock()
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name: "mc", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
	}); !errors.Is(err, ErrPortShareAlreadyExists) {
		t.Fatalf("colliding dto.Name='mc.bob' err = %v, want ErrPortShareAlreadyExists", err)
	}

	// Verify pen.json and live routes were NOT modified by any spoofed response!
	persisted, err := LoadPenConfig(hostsBase, zone)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.PortShares) != 2 {
		t.Fatalf("persisted port shares = %+v, want strictly the 2 seeded shares", persisted.PortShares)
	}
	for _, ps := range persisted.PortShares {
		if ps.Name == "valheim" && !slices.Equal(ps.Ports, []uint16{2456}) {
			t.Fatalf("valheim was overwritten: %+v", ps)
		}
		if ps.Name == "mc.bob" && !slices.Equal(ps.Ports, []uint16{25565}) {
			t.Fatalf("mc.bob was overwritten: %+v", ps)
		}
	}
	mu.Lock()
	gotDeleted := len(deletedIDs)
	mu.Unlock()
	if gotDeleted != 3 {
		t.Fatalf("expected 3 rollback DELETE calls for 3 rejected spoofed responses, got %d", gotDeleted)
	}

	// 4. Legitimate non-owner delegated suffix ("minecraft.alice") MUST succeed!
	mu.Lock()
	overrideName = "minecraft.alice"
	mu.Unlock()
	res, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
	})
	if err != nil {
		t.Fatalf("legitimate delegated suffix minecraft.alice failed: %v", err)
	}
	if res.PortShare.Name != "minecraft.alice" {
		t.Fatalf("res.PortShare.Name = %q, want minecraft.alice", res.PortShare.Name)
	}
}

// ---------------------------------------------------------------------------
// GS-MED-11 & GS-INFO-02: Oversized UDP drop without killing flow, rate-limit
// before lastActive/remoteAddr update, and instant Close() on idle pre-prelude TCP
// ---------------------------------------------------------------------------

func TestGS_MED_11_And_INFO_02_Hardening(t *testing.T) {
	t.Parallel()

	t.Run("OversizedReturnUDPDatagramDoesNotKillFlow", func(t *testing.T) {
		t.Parallel()
		const zone = "alpha.pens.example.test"
		// Local UDP server replies with an oversized 1492B datagram to "BIG", and echoes small ones.
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		udpPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		go func() {
			buf := make([]byte, 2048)
			big := bytes.Repeat([]byte("M"), 1492)
			for {
				n, raddr, rerr := pc.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				if string(buf[:n]) == "BIG" {
					_, _ = pc.WriteToUDP(big, raddr)
				} else {
					_, _ = pc.WriteToUDP(buf[:n], raddr)
				}
			}
		}()

		topo := newFakeMeshTopology("100.64.0.2")
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "bedrock", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}, AllowFragmentedUDP: false})
		if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		sid := portshare.ComputeShareID(zone, "", "bedrock")
		bigTrigger, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 9), []byte("BIG"), false)
		wgUDP.Inject(aliceIP.String()+":55400", bigTrigger)
		// Oversized 1492B reply must be dropped (not forwarded over WG).
		if _, ok := wgUDP.Recv(120 * time.Millisecond); ok {
			t.Fatal("oversized 1492B reply must be dropped when AllowFragmentedUDP=false")
		}
		// Same flow MUST still be alive for subsequent valid datagrams!
		smallPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 9), []byte("still-alive"), false)
		wgUDP.Inject(aliceIP.String()+":55400", smallPkt)
		d, ok := wgUDP.Recv(2 * time.Second)
		if !ok || string(d.data[portshare.HeaderSize:]) != "still-alive" {
			t.Fatalf("subsequent datagram on same flow = (%v, %q), want still-alive", ok, string(d.data))
		}
	})

	t.Run("RateLimitedUDP_DoesNotRefreshLastActiveOrRemoteAddr", func(t *testing.T) {
		t.Parallel()
		const zone = "alpha.pens.example.test"
		udpPort, stopUDP := startLocalUDPEcho(t)
		defer stopUDP()

		var clockMu sync.Mutex
		curNow := time.Unix(1750000000, 0)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}

		topo := newFakeMeshTopology("100.64.0.2")
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
			Now:            nowFn,
			UDPRatePPS:     0.001, // effectively no refill
			UDPRateBurst:   1.0,   // allow exactly 1 packet
			AuthCacheTTL:   time.Hour,
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
		if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		sid := portshare.ComputeShareID(zone, "", "valheim")
		p1, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 1), []byte("first"), false)
		wgUDP.Inject(aliceIP.String()+":55501", p1)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected first packet to succeed")
		}

		fk := udpFlowKey{PeerNodePub: penlock.NodePublicBytes(aliceKey), ShareID: sid, PortIdx: 0, FlowID: 1}
		srv.udpMu.Lock()
		flow := srv.udpFlows[fk]
		srv.udpMu.Unlock()
		if flow == nil {
			t.Fatal("expected active flow")
		}
		origTS := flow.lastActive.Load()
		origAddr := flow.getRemoteAddr().String()

		// Advance clock 10s (still < refill for 0.001 pps) and send rate-limited packet from new port.
		clockMu.Lock()
		curNow = curNow.Add(10 * time.Second)
		clockMu.Unlock()
		p2, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 1), []byte("dropped"), false)
		wgUDP.Inject(aliceIP.String()+":55502", p2)
		time.Sleep(60 * time.Millisecond)

		if flow.lastActive.Load() != origTS {
			t.Fatalf("rate-limited packet updated lastActive from %d to %d", origTS, flow.lastActive.Load())
		}
		if gotAddr := flow.getRemoteAddr().String(); gotAddr != origAddr {
			t.Fatalf("rate-limited packet updated remoteAddr from %q to %q", origAddr, gotAddr)
		}
	})

	t.Run("CloseReturnsImmediatelyWithIdlePrePreludeTCPClients", func(t *testing.T) {
		t.Parallel()
		const zone = "alpha.pens.example.test"
		topo := newFakeMeshTopology("100.64.0.2")
		tcpLn := newPipeTCPListener()
		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:              zone,
			SelfNodePubKey:    penlock.NodePublicBytes(topo.selfKey),
			Lookup:            topo.Lookup,
			TCPPreludeTimeout: 5 * time.Second, // long timeout to verify Close() cancels immediately!
		})
		if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
			t.Fatal(err)
		}

		var idleConns []net.Conn
		for i := range 4 {
			c, err := tcpLn.DialFrom(fmt.Sprintf("100.64.0.10:%d", 56000+i))
			if err != nil {
				t.Fatal(err)
			}
			idleConns = append(idleConns, c)
		}
		defer func() {
			for _, c := range idleConns {
				_ = c.Close()
			}
		}()
		// Wait briefly for serveTCP to accept all 4 connections.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			srv.udpMu.Lock()
			n := len(srv.pendingTCPConns)
			srv.udpMu.Unlock()
			if n == 4 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}

		start := time.Now()
		srv.Close()
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("portShareServer.Close() blocked %v waiting on idle pre-prelude clients (expected immediate close)", elapsed)
		}
	})
}

// ---------------------------------------------------------------------------
// I-126 #4: UDP Peer Auth Runs Before Route Lookup
// ---------------------------------------------------------------------------

func TestI126_04_UDPPeerAuthBeforeRouteLookup(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.40")
	aliceKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      aliceIP,
		Key:     aliceKey,
		Handle:  "alice",
		CurAddr: "198.51.100.40:51820",
	})

	relayedIP := netip.MustParseAddr("100.64.0.41")
	relayedKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      relayedIP,
		Key:     relayedKey,
		Handle:  "bob",
		CurAddr: "", // relayed peer
	})

	taggedIP := netip.MustParseAddr("100.64.0.42")
	taggedKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      taggedIP,
		Key:     taggedKey,
		Handle:  "srv",
		Tags:    []string{"tag:server"},
		CurAddr: "198.51.100.42:51820",
	})

	pingCh := make(chan netip.Addr, 4)
	topo.pingFn = func(_ context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
		select {
		case pingCh <- ip:
		default:
		}
		// Keep peer relayed so negative relayed entry stays cached for packet 2.
		return &ipnstate.PingResult{IP: ip.String(), DERPRegionID: 1}, nil
	}

	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:           zone,
		SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
		Lookup:         topo.Lookup,
		StatusFn:       topo.Status,
		PingDisco:      topo.PingDisco,
	})
	valheimSpec := PortShareSpec{
		Name:  "valheim",
		Proto: portshare.ProtoUDP,
		Ports: []uint16{udpPort},
	}
	srv.SetRoute(valheimSpec)
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	validSID := portshare.ComputeShareID(zone, "", "valheim")
	unknownSID := portshare.ComputeShareID(zone, "", "nonexistent-udp-share")

	makePkt := func(sid [portshare.ShareIDSize]byte, payload []byte) []byte {
		pkt, err := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, 1), payload, true)
		if err != nil {
			t.Fatalf("EncodeUDPDatagram: %v", err)
		}
		return pkt
	}

	// Acquiring srv.routesMu.Lock() guarantees any call to srv.lookupRoute()
	// would block instead of returning immediately.
	assertNoRouteLookup := func(name string, fn func()) {
		t.Helper()
		srv.routesMu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			fn()
		}()
		select {
		case <-done:
			srv.routesMu.Unlock()
		case <-time.After(500 * time.Millisecond):
			srv.routesMu.Unlock()
			<-done
			t.Fatalf("%s unexpectedly blocked on routesMu (called lookupRoute before peer auth)", name)
		}
	}

	// 1. Non-mesh IP and Core IP (100.64.0.1) MUST be rejected before header decode,
	//    route lookup, or authQueue enqueue.
	beforeLookups := topo.lookups.Load()
	validPkt := makePkt(validSID, []byte("probe"))
	assertNoRouteLookup("non-mesh IP", func() {
		srv.handleRawUDPDatagram(validPkt, &net.UDPAddr{IP: net.ParseIP("192.0.2.55"), Port: 41000})
	})
	assertNoRouteLookup("core IP 100.64.0.1", func() {
		srv.handleRawUDPDatagram(validPkt, &net.UDPAddr{IP: net.ParseIP("100.64.0.1"), Port: 41000})
	})
	if topo.lookups.Load() != beforeLookups {
		t.Fatalf("non-mesh/core UDP packets triggered peer Lookup (%d -> %d)", beforeLookups, topo.lookups.Load())
	}

	// 2. Unauthenticated (tagged) mesh peer probing a NON-EXISTENT ShareID MUST
	//    still execute authenticatePeerLive BEFORE lookupRoute and populate the
	//    negative auth cache without touching routesMu.
	unknownPkt := makePkt(unknownSID, []byte("unauth-probe"))
	taggedAddr := &net.UDPAddr{IP: net.ParseIP(taggedIP.String()), Port: 42000}
	beforeTagged := topo.lookups.Load()
	assertNoRouteLookup("unauthenticated peer processUDPAuthWork", func() {
		hdr, err := portshare.DecodeUDPHeader(unknownPkt[:portshare.HeaderSize])
		if err != nil {
			t.Fatal(err)
		}
		srv.processUDPAuthWork(udpAuthWorkItem{
			hdr:     hdr,
			payload: unknownPkt[portshare.HeaderSize:],
			raddr:   taggedAddr,
			rip:     taggedIP,
		})
	})
	if topo.lookups.Load() <= beforeTagged {
		t.Fatal("expected authenticatePeerLive (Lookup) to run BEFORE lookupRoute for unauthenticated UDP peer")
	}
	cachedTagged, hit := srv.authCache.Get(taggedIP)
	if !hit || cachedTagged.Allowed {
		t.Fatalf("expected negatively cached auth entry for taggedIP, got (auth=%+v, hit=%v)", cachedTagged, hit)
	}

	// 3. Subsequent packet from negatively cached IP targeting a REAL route MUST
	//    drop silently in handleRawUDPDatagram without touching lookupRoute or Lookup.
	afterTagged := topo.lookups.Load()
	assertNoRouteLookup("negatively cached peer hot-path drop", func() {
		srv.handleRawUDPDatagram(validPkt, taggedAddr)
	})
	if topo.lookups.Load() != afterTagged {
		t.Fatalf("negatively cached UDP peer triggered extra Lookup (%d -> %d)", afterTagged, topo.lookups.Load())
	}

	// 4. Relayed authorized peer probing a NON-EXISTENT ShareID MUST authenticate
	//    and fire the bounded async PingDisco nudge BEFORE lookupRoute, and drop
	//    subsequent packets on the hot path without touching lookupRoute.
	relayedAddr := &net.UDPAddr{IP: net.ParseIP(relayedIP.String()), Port: 43000}
	assertNoRouteLookup("relayed peer processUDPAuthWork", func() {
		hdr, err := portshare.DecodeUDPHeader(unknownPkt[:portshare.HeaderSize])
		if err != nil {
			t.Fatal(err)
		}
		srv.processUDPAuthWork(udpAuthWorkItem{
			hdr:     hdr,
			payload: unknownPkt[portshare.HeaderSize:],
			raddr:   relayedAddr,
			rip:     relayedIP,
		})
	})
	select {
	case gotIP := <-pingCh:
		if gotIP != relayedIP {
			t.Fatalf("async PingDisco target = %v, want %v", gotIP, relayedIP)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected bounded async PingDisco nudge for relayed peer before route lookup")
	}
	assertNoRouteLookup("relayed peer hot-path drop", func() {
		srv.handleRawUDPDatagram(validPkt, relayedAddr)
	})

	// 5. Oversized payload on peer cache miss drops without touching routesMu or Lookup.
	oversized := make([]byte, portshare.HeaderSize+portshare.MaxFragmentedUDPPayload+1)
	copy(oversized[:portshare.HeaderSize], validPkt[:portshare.HeaderSize])
	missIP := netip.MustParseAddr("100.64.0.49")
	beforeOversized := topo.lookups.Load()
	assertNoRouteLookup("oversized payload on peer cache miss", func() {
		srv.handleRawUDPDatagram(oversized, &net.UDPAddr{IP: net.ParseIP(missIP.String()), Port: 44000})
	})
	time.Sleep(40 * time.Millisecond)
	if topo.lookups.Load() != beforeOversized {
		t.Fatalf("oversized UDP payload triggered auth worker Lookup (%d -> %d)", beforeOversized, topo.lookups.Load())
	}

	// 6. Legitimate direct peer still succeeds end-to-end.
	wgUDP.Inject(aliceIP.String()+":45000", makePkt(validSID, []byte("hello-udp")))
	resp, ok := wgUDP.Recv(2 * time.Second)
	if !ok {
		t.Fatal("expected legitimate direct UDP peer to receive echo response")
	}
	if !bytes.Equal(resp.data[portshare.HeaderSize:], []byte("hello-udp")) {
		t.Fatalf("echo payload = %q, want %q", resp.data[portshare.HeaderSize:], "hello-udp")
	}
}
