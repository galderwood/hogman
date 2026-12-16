package state

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestIsReservedGamePortAndPickAgentProxyPortSkipsGamePorts(t *testing.T) {
	t.Parallel()

	for _, p := range []int{19132, 19133, 25565} {
		if !IsReservedGamePort(p) {
			t.Errorf("IsReservedGamePort(%d) = false, want true", p)
		}
	}
	for _, p := range []int{17000, 19131, 19134, 25564, 25566, 26999} {
		if IsReservedGamePort(p) {
			t.Errorf("IsReservedGamePort(%d) = true, want false", p)
		}
	}

	// Range containing ONLY reserved game ports must fail with no free port.
	if p, err := pickAgentProxyPortInRange(19132, 19133, func(int) bool { return true }); err == nil {
		t.Fatalf("expected error when only reserved game ports exist, got port %d", p)
	}
	if p, err := pickAgentProxyPortInRange(25565, 25565, func(int) bool { return true }); err == nil {
		t.Fatalf("expected error on single reserved game port 25565, got %d", p)
	}

	// Range [19132, 19134] must ALWAYS pick 19134 and never probe 19132 or 19133.
	for range 32 {
		p, err := pickAgentProxyPortInRange(19132, 19134, func(cand int) bool {
			if cand == 19132 || cand == 19133 {
				t.Fatalf("probed reserved game port %d", cand)
			}
			return true
		})
		if err != nil || p != 19134 {
			t.Fatalf("pickAgentProxyPortInRange(19132, 19134) = (%d, %v), want (19134, nil)", p, err)
		}
	}

	// Range [25564, 25566] with 25564 busy must pick 25566 (never 25565).
	for range 32 {
		p, err := pickAgentProxyPortInRange(25564, 25566, func(cand int) bool {
			if cand == 25565 {
				t.Fatalf("probed reserved game port 25565")
			}
			return cand == 25566
		})
		if err != nil || p != 25566 {
			t.Fatalf("pickAgentProxyPortInRange(25564, 25566) = (%d, %v), want (25566, nil)", p, err)
		}
	}

	// Live PickAgentProxyAddr returns a valid non-game port in [PortMin, PortMax].
	addr, err := PickAgentProxyAddr()
	if err != nil {
		t.Fatalf("PickAgentProxyAddr: %v", err)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("unexpected PickAgentProxyAddr: %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < PortMin || port > PortMax || IsReservedGamePort(port) {
		t.Fatalf("PickAgentProxyAddr returned invalid/reserved port %d", port)
	}
}

func TestCollectInstalledInternalPorts(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "hogman")
	hostsBase := filepath.Join(tmp, "hogman-hosts")

	penAlpha := filepath.Join(cfgBase, "alpha.pens.example.test")
	penBeta := filepath.Join(cfgBase, "beta.pens.example.test")
	for _, d := range []string{penAlpha, penBeta, hostsBase} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := (&AgentConfig{
		Zone:      "alpha.pens.example.test",
		ProxyAddr: "127.0.0.1:18420",
	}).Save(penAlpha); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penAlpha, "penlock.addr"), []byte("tcp:127.0.0.1:18421\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penBeta, "proxy.addr"), []byte("127.0.0.1:18422\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgBase, "console.addr"), []byte("tcp://127.0.0.1:18423\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostsBase, "hostd.addr"), []byte("tcp:127.0.0.1:18424\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Non-loopback and unix endpoints and symlinks must be ignored safely.
	if err := os.WriteFile(filepath.Join(penBeta, "penlock.addr"), []byte("unix:/tmp/foo.sock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	externalFile := filepath.Join(tmp, "ext.addr")
	if err := os.WriteFile(externalFile, []byte("tcp:127.0.0.1:19999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(externalFile, filepath.Join(penBeta, "console.addr"))

	got := CollectInstalledInternalPorts(cfgBase)
	for _, want := range []uint16{18420, 18421, 18422, 18423, 18424} {
		if !got[want] {
			t.Errorf("CollectInstalledInternalPorts(cfgBase) missing port %d (got %v)", want, got)
		}
	}
	if got[19999] {
		t.Error("CollectInstalledInternalPorts followed symlinked addr file")
	}
	if got[25565] || got[19132] {
		t.Error("CollectInstalledInternalPorts unexpectedly blocked unbound game ports")
	}

	// Passing parent config dir (<tmp>) also discovers both hogman/ and hogman-hosts/.
	gotParent := CollectInstalledInternalPorts(tmp)
	for _, want := range []uint16{18420, 18421, 18422, 18423, 18424} {
		if !gotParent[want] {
			t.Errorf("CollectInstalledInternalPorts(parent) missing port %d (got %v)", want, gotParent)
		}
	}

	// GS-MED-05: dashboard.addr discovery and symmetric sibling scan when root is hogman-hosts.
	if err := WriteLoopbackAddrFile(filepath.Join(cfgBase, DashboardAddrFilename), "127.0.0.1:18425"); err != nil {
		t.Fatalf("WriteLoopbackAddrFile(dashboard.addr): %v", err)
	}
	gotFromHosts := CollectInstalledInternalPorts(hostsBase)
	for _, want := range []uint16{18420, 18421, 18422, 18423, 18424, 18425} {
		if !gotFromHosts[want] {
			t.Errorf("CollectInstalledInternalPorts(hostsBase) missing sibling/dashboard port %d (got %v)", want, gotFromHosts)
		}
	}
}

func TestWriteAndRemoveLoopbackAddrFile_GS_MED_05(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	addrPath := filepath.Join(tmp, "sub", DashboardAddrFilename)

	if err := WriteLoopbackAddrFile(addrPath, "127.0.0.1:24567"); err != nil {
		t.Fatalf("WriteLoopbackAddrFile valid: %v", err)
	}
	fi, err := os.Lstat(addrPath)
	if err != nil {
		t.Fatalf("Lstat written addr file: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("addr file mode = %o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(addrPath)
	if err != nil || string(raw) != "127.0.0.1:24567\n" {
		t.Fatalf("addr file contents = (%q, %v), want %q", string(raw), err, "127.0.0.1:24567\n")
	}

	// Reject invalid/non-127.0.0.1 addresses.
	for _, bad := range []string{"", "0.0.0.0:18080", "10.0.0.1:18080", "[::1]:18080", "localhost:18080", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1", "unix:/tmp/a.sock"} {
		if err := WriteLoopbackAddrFile(addrPath, bad); err == nil {
			t.Errorf("WriteLoopbackAddrFile(%q) unexpectedly succeeded", bad)
		}
	}

	// Reject symlink at target.
	realTarget := filepath.Join(tmp, "real.txt")
	if err := os.WriteFile(realTarget, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTarget := filepath.Join(tmp, "sym.addr")
	if err := os.Symlink(realTarget, symTarget); err != nil {
		t.Fatalf("Symlink(target): %v", err)
	}
	if err := WriteLoopbackAddrFile(symTarget, "127.0.0.1:24568"); err == nil {
		t.Fatal("WriteLoopbackAddrFile followed symlink target")
	}
	// RemoveLoopbackAddrFile must refuse symlinks.
	RemoveLoopbackAddrFile(symTarget)
	if _, err := os.Lstat(symTarget); err != nil {
		t.Fatal("RemoveLoopbackAddrFile removed symlink target")
	}

	// Reject symlink at parent directory.
	realDir := filepath.Join(tmp, "realdir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(tmp, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("Symlink(parent): %v", err)
	}
	if err := WriteLoopbackAddrFile(filepath.Join(symDir, ConsoleAddrFilename), "127.0.0.1:24569"); err == nil {
		t.Fatal("WriteLoopbackAddrFile followed symlink parent dir")
	}

	// RemoveLoopbackAddrFile cleanly removes regular file and ignores missing file.
	RemoveLoopbackAddrFile(addrPath)
	if _, err := os.Lstat(addrPath); !os.IsNotExist(err) {
		t.Fatalf("expected addrPath removed, got err=%v", err)
	}
	RemoveLoopbackAddrFile(addrPath)
}

func TestCollectInstalledInternalPortsStrict_GS_MED_05(t *testing.T) {
	t.Parallel()

	// Happy path across multiple separate roots (custom hostsBase + cfgBase) + valid unix penlock.addr.
	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "hogman")
	customHosts := filepath.Join(tmp, "custom-hosts")
	penAlpha := filepath.Join(cfgBase, "alpha.pens.example.test")
	for _, d := range []string{penAlpha, customHosts} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteLoopbackAddrFile(filepath.Join(cfgBase, DashboardAddrFilename), "127.0.0.1:18501"); err != nil {
		t.Fatal(err)
	}
	if err := WriteLoopbackAddrFile(filepath.Join(cfgBase, ConsoleAddrFilename), "127.0.0.1:18502"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penAlpha, "penlock.addr"), []byte("unix:/tmp/penlock.sock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customHosts, "hostd.addr"), []byte("tcp:127.0.0.1:18503\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := CollectInstalledInternalPortsStrict(customHosts, cfgBase)
	if err != nil {
		t.Fatalf("CollectInstalledInternalPortsStrict(valid): %v", err)
	}
	for _, want := range []uint16{18501, 18502, 18503} {
		if !got[want] {
			t.Errorf("missing expected port %d in %v", want, got)
		}
	}

	// Fail-closed cases for penlock.addr, dashboard.addr, and console.addr.
	failCases := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{
			name: "symlink_dashboard_addr",
			setup: func(t *testing.T, dir string) {
				ext := filepath.Join(dir, "ext.txt")
				_ = os.WriteFile(ext, []byte("127.0.0.1:19001\n"), 0o600)
				_ = os.Symlink(ext, filepath.Join(dir, DashboardAddrFilename))
			},
		},
		{
			name: "symlink_console_addr",
			setup: func(t *testing.T, dir string) {
				ext := filepath.Join(dir, "ext.txt")
				_ = os.WriteFile(ext, []byte("127.0.0.1:19002\n"), 0o600)
				_ = os.Symlink(ext, filepath.Join(dir, ConsoleAddrFilename))
			},
		},
		{
			name: "symlink_penlock_addr",
			setup: func(t *testing.T, dir string) {
				ext := filepath.Join(dir, "ext.txt")
				_ = os.WriteFile(ext, []byte("tcp:127.0.0.1:19003\n"), 0o600)
				_ = os.Symlink(ext, filepath.Join(dir, "penlock.addr"))
			},
		},
		{
			name: "oversized_dashboard_addr",
			setup: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, DashboardAddrFilename), []byte(strings.Repeat("1", maxInternalAddrFileBytes+1)), 0o600)
			},
		},
		{
			name: "non_loopback_console_addr",
			setup: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, ConsoleAddrFilename), []byte("10.0.0.5:18500\n"), 0o600)
			},
		},
		{
			name: "malformed_penlock_addr",
			setup: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, "penlock.addr"), []byte("not-an-endpoint\n"), 0o600)
			},
		},
		{
			name: "unix_rejected_in_dashboard_addr",
			setup: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, DashboardAddrFilename), []byte("unix:/tmp/dash.sock\n"), 0o600)
			},
		},
		{
			name: "empty_console_addr",
			setup: func(t *testing.T, dir string) {
				_ = os.WriteFile(filepath.Join(dir, ConsoleAddrFilename), []byte("   \n"), 0o600)
			},
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			d := filepath.Join(t.TempDir(), "hogman")
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, d)
			if _, err := CollectInstalledInternalPortsStrict(d); err == nil {
				t.Fatalf("CollectInstalledInternalPortsStrict(%s) succeeded, want fail-closed error", tc.name)
			}
		})
	}
}
