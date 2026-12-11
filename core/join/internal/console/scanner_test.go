package console

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestTargetPortAllLoopbackAliases(t *testing.T) {
	cases := []struct {
		target string
		want   int
	}{
		{"8123", 8123},
		{"2375", 2375},
		{"http://127.0.0.1:8123", 8123},
		{"http://127.0.0.2:2375", 2375},
		{"http://127.255.255.254:6379", 6379},
		{"http://[::1]:2375", 2375},
		{"http://[0:0:0:0:0:0:0:1]:2375", 2375},
		{"http://[::ffff:127.0.0.1]:2375", 2375},
		{"http://[::ffff:127.0.0.2]:6060", 6060},
		{"http://localhost:8080", 8080},
		{"http://x.localhost:54321", 54321},
		{"http://a.b.localhost.:2376", 2376},
		{"https://localhost", 443},
		{"http://127.0.0.2", 80},
		{"http://192.168.1.10:8080", 0},
		{"http://100.64.0.1:8080", 0},
		{"http://169.254.169.254:80", 0},
		{"http://0.0.0.0:2375", 0},
		{"http://[::]:2375", 0},
		{"http://[::1%25lo0]:2375", 0},
		{"unix:///var/run/docker.sock", 0},
		{"/tmp/folder", 0},
	}
	for _, tc := range cases {
		if got := targetPort(tc.target); got != tc.want {
			t.Errorf("targetPort(%q) = %d, want %d", tc.target, got, tc.want)
		}
	}
}

func TestClassifyBindAddrFormats(t *testing.T) {
	cases := []struct {
		raw  string
		port int
		exp  Exposure
		ok   bool
	}{
		{"127.0.0.1:8123", 8123, ExposureLoopback, true},
		{"[::1]:8123", 8123, ExposureLoopback, true},
		{"localhost:3000", 3000, ExposureLoopback, true},
		{"127.0.0.1%lo:8080", 8080, ExposureLoopback, true},
		{"*:8123", 8123, ExposureLAN, true},
		{"0.0.0.0:8123", 8123, ExposureLAN, true},
		{"[::]:8123", 8123, ExposureLAN, true},
		{"192.168.1.50:8096", 8096, ExposureLAN, true},
		{"[fe80::1%en0]:8096", 8096, ExposureLAN, true},
		{"", 0, ExposureUnknown, false},
		{"notaport", 0, ExposureUnknown, false},
		{"127.0.0.1:99999", 0, ExposureUnknown, false},
	}
	for _, tc := range cases {
		_, port, exp, ok := ClassifyBindAddr(tc.raw)
		if ok != tc.ok || port != tc.port || exp != tc.exp {
			t.Errorf("ClassifyBindAddr(%q) = (port=%d, exp=%q, ok=%v), want (port=%d, exp=%q, ok=%v)",
				tc.raw, port, exp, ok, tc.port, tc.exp, tc.ok)
		}
	}
}

func TestCleanProcessLabelScrubsInlineSecrets(t *testing.T) {
	cases := []struct {
		proc    string
		cmdline string
		want    string
	}{
		{"python3", `python3 -c "API_KEY=supersecret; import http.server"`, "python3"},
		{"python", `python -c "TOKEN=xyz"`, "python"},
		{"python3", `python3 -c"API_KEY=secret"`, "python3"},
		{"python3", `python3 -uc "API_KEY=secret"`, "python3"},
		{"python3", `python3 -m http.server --bind 127.0.0.1 8000`, "python3"},
		{"node", `node -e "const SECRET='hunter2'"`, "node"},
		{"node", `node -p "process.env.SECRET"`, "node"},
		{"node", `node -pe "process.env.SECRET"`, "node"},
		{"node", `node --print "process.env.SECRET"`, "node"},
		{"node", `node --print="SECRET=1"`, "node"},
		{"node", `node --eval "process.env.SECRET"`, "node"},
		{"node", `node --eval="SECRET=1"`, "node"},
		{"ruby", `ruby -e 'puts "PASSWORD=secret"'`, "ruby"},
		{"ruby", `ruby -we 'puts "PASSWORD=secret"'`, "ruby"},
		{"python3", `python3 --command "DB_PASS=secret"`, "python3"},
		{"python3", `python3 API_KEY=secret app.py`, "python3"},
		{"node", `node TOKEN=123 server.js`, "node"},
		// Value-taking flags must skip their space-separated arguments.
		{"node", `node --env-file secret.js -r preload.js --require hook.cjs --import init.mjs --loader l.mjs --config cfg.js /app/dashboard.ts`, "dashboard"},
		{"python3", `python3 -W default -X dev -I /opt/inc -f cfg.py /srv/demo/my_server.py --port 8080`, "my_server"},
		{"java", `java -cp /opt/secret.jar com.example.Main`, "java"},
		{"java", `java -classpath /opt/secret.jar com.example.Main`, "java"},
		{"java", `java -Dapi.key=secret -jar /opt/service/tracker.jar`, "tracker"},
		// Unrecognized script extensions must fall back to clean process name.
		{"python3", `python3 /srv/secret_token_blob`, "python3"},
		{"node", `node /tmp/creds.env`, "node"},
		{"node", `node --inspect=127.0.0.1:9229 /app/dashboard.js --token=abc`, "dashboard"},
		{"php", `php -f /var/www/ignored.php /var/www/index.php`, "index"},
		{"caddy", `caddy run --config /etc/caddy/Caddyfile`, "caddy"},
	}
	for _, tc := range cases {
		got := cleanProcessLabel(tc.proc, tc.cmdline)
		if got != tc.want {
			t.Errorf("cleanProcessLabel(%q, %q) = %q, want %q", tc.proc, tc.cmdline, got, tc.want)
		}
		for _, secret := range []string{"API_KEY", "supersecret", "TOKEN", "hunter2", "SECRET", "PASSWORD", "DB_PASS", "abc"} {
			if strings.Contains(got, secret) {
				t.Errorf("cleanProcessLabel(%q, %q) leaked secret %q in %q", tc.proc, tc.cmdline, secret, got)
			}
		}
	}
}

func TestSanitizeSuggestedNameNoTruncation(t *testing.T) {
	exact24 := "abcdefghijklmnopqrstuvwx" // len == 24
	if got := sanitizeSuggestedName(exact24, 8080); got != exact24 {
		t.Errorf("sanitizeSuggestedName(len=24) = %q, want %q", got, exact24)
	}
	over24 := "abcdefghijklmnopqrstuvwxy" // len == 25
	if got := sanitizeSuggestedName(over24, 8080); got != "app-8080" {
		t.Errorf("sanitizeSuggestedName(len=25) = %q, want app-8080 (must never truncate)", got)
	}
	veryLong := "my_super_descriptive_long_service_name"
	if got := sanitizeSuggestedName(veryLong, 3000); got != "app-3000" {
		t.Errorf("sanitizeSuggestedName(%q) = %q, want app-3000", veryLong, got)
	}
	for _, reserved := range []string{"home", "admin", "list", "stop", ""} {
		if got := sanitizeSuggestedName(reserved, 4000); got != "app-4000" {
			t.Errorf("sanitizeSuggestedName(%q) = %q, want app-4000", reserved, got)
		}
	}
}

func TestAggregateListenersDockerBlockedAndDangerousMetadata(t *testing.T) {
	raw := []RawListener{
		{PID: 100, Process: "hogman", Addr: "127.0.0.1:54321"},
		{PID: 101, Process: "dockerd", Addr: "127.0.0.1:2375"},
		{PID: 102, Process: "dockerd", Addr: "0.0.0.0:2376"},
		{PID: 103, Process: "redis-server", Addr: "127.0.0.1:6379"},
		{PID: 104, Process: "python3", Command: `python3 -c "API_KEY=secret"`, Addr: "*:8081"},
		{PID: 105, Process: "myapp", Addr: "127.0.0.1:9000"},
		{PID: 106, Process: "chrome", Addr: "127.0.0.1:9222"},
		{PID: 107, Process: "node", Addr: "127.0.0.1:9229"},
		{PID: 108, Process: "java", Addr: "127.0.0.1:5005"},
		{PID: 109, Process: "etcd", Addr: "127.0.0.1:2379"},
	}
	servers := AggregateListeners(raw, map[int]bool{9000: true}, nil, false)
	byPort := make(map[int]LocalServer, len(servers))
	for _, s := range servers {
		byPort[s.Port] = s
	}

	if _, ok := byPort[54321]; ok {
		t.Error("expected hogman process to be excluded")
	}
	if _, ok := byPort[9000]; ok {
		t.Error("expected excluded internal port 9000 to be omitted")
	}

	for _, dp := range []int{2375, 2376} {
		srv, ok := byPort[dp]
		if !ok {
			t.Fatalf("expected Docker port %d to appear as blocked entry", dp)
		}
		if !srv.Blocked || srv.BlockedReason != DockerAPIPortBlockedMessage {
			t.Errorf("port %d expected Blocked=true with canonical reason, got %+v", dp, srv)
		}
	}

	for _, dbgPort := range []int{9222, 9229} {
		srv, ok := byPort[dbgPort]
		if !ok {
			t.Fatalf("expected debugger port %d to appear as blocked entry", dbgPort)
		}
		if !srv.Blocked || srv.BlockedReason != DebuggerPortBlockedMessage {
			t.Errorf("port %d expected Blocked=true with debugger reason, got %+v", dbgPort, srv)
		}
	}

	for _, tc := range []struct {
		port  int
		token string
	}{
		{6379, "6379"},
		{5005, "5005"},
		{2379, "2379"},
	} {
		srv, ok := byPort[tc.port]
		if !ok {
			t.Fatalf("expected dangerous port %d", tc.port)
		}
		if srv.DangerousToken != tc.token || srv.DangerousReason == "" {
			t.Errorf("port %d expected dangerous token %q, got %+v", tc.port, tc.token, srv)
		}
	}

	redis := byPort[6379]
	if redis.Exposure != ExposureLoopback {
		t.Errorf("Redis exposure = %q, want loopback", redis.Exposure)
	}

	py, ok := byPort[8081]
	if !ok {
		t.Fatal("expected port 8081")
	}
	if py.Exposure != ExposureLAN || py.LockdownTip == "" {
		t.Errorf("expected LAN exposure + lockdown tip for *:8081, got %+v", py)
	}
	if strings.Contains(py.Label, "API_KEY") || strings.Contains(py.Label, "secret") {
		t.Errorf("port 8081 label leaked secret: %q", py.Label)
	}
}

func TestAggregateListenersUnknownBindNeverClassifiedLoopback(t *testing.T) {
	raw := []RawListener{
		{Process: "Home Assistant", Port: 8123, UnknownBind: true},
		{Process: "Local web app", Port: 3000, IPv6Only: true, UnknownBind: true},
	}
	servers := AggregateListeners(raw, nil, nil, true)
	byPort := make(map[int]LocalServer, len(servers))
	for _, s := range servers {
		byPort[s.Port] = s
	}

	ha, ok := byPort[8123]
	if !ok {
		t.Fatal("expected port 8123")
	}
	if ha.Exposure != ExposureUnknown {
		t.Errorf("probe-only port 8123 Exposure = %q, want %q", ha.Exposure, ExposureUnknown)
	}
	if len(ha.BindAddrs) != 0 {
		t.Errorf("probe-only port 8123 must not fabricate BindAddrs, got %v", ha.BindAddrs)
	}

	v6, ok := byPort[3000]
	if !ok {
		t.Fatal("expected port 3000")
	}
	if v6.Exposure != ExposureUnknown || v6.Target != "http://[::1]:3000" {
		t.Errorf("probe-only IPv6 port 3000 = (exp=%q, target=%q), want (unknown, http://[::1]:3000)", v6.Exposure, v6.Target)
	}
}

func TestValidateConsoleShareTargetSecurityMatrix(t *testing.T) {
	homeDir, outsideDir, configBase, sharesBase, hostsBase := setupTestHome(t)
	baseOpts := TargetValidationOptions{
		HomeDir:       homeDir,
		ProtectedDirs: []string{configBase, sharesBase, hostsBase},
		InternalPorts: map[int]bool{54321: true, 17420: true},
	}

	// 1. Hard-blocked Docker TCP API (2375 & 2376) across EVERY loopback alias.
	dockerTargets := []string{
		"2375",
		"2376",
		"http://127.0.0.1:2375",
		"https://127.0.0.1:2376",
		"http://127.0.0.2:2375",
		"http://[::1]:2375",
		"http://[::ffff:127.0.0.1]:2376",
		"http://localhost:2375",
		"http://x.localhost:2375",
		"HTTP://x.localhost.:2376",
	}
	for _, target := range dockerTargets {
		opts := baseOpts
		opts.ConfirmDangerousTarget = "2375" // even with confirmation, Docker is hard-blocked
		_, err := ValidateConsoleShareTarget(target, opts)
		var pe *TargetPolicyError
		if !errors.As(err, &pe) || pe.HTTPStatus != http.StatusForbidden || pe.Message != DockerAPIPortBlockedMessage {
			t.Errorf("ValidateConsoleShareTarget(%q) = %v, want 403 %q", target, err, DockerAPIPortBlockedMessage)
		}
	}

	// 1b. Hard-blocked Chrome DevTools (9222) and Node inspector (9229) across EVERY loopback alias.
	debuggerTargets := []string{
		"9222",
		"9229",
		"http://127.0.0.1:9222",
		"https://127.0.0.1:9229",
		"http://127.0.0.2:9222",
		"http://[::1]:9229",
		"http://[::ffff:127.0.0.1]:9222",
		"http://localhost:9229",
		"http://x.localhost:9222",
		"HTTP://x.localhost.:9229",
	}
	for _, target := range debuggerTargets {
		opts := baseOpts
		opts.ConfirmDangerousTarget = "9222" // hard-blocked even with confirmation
		_, err := ValidateConsoleShareTarget(target, opts)
		var pe *TargetPolicyError
		if !errors.As(err, &pe) || pe.HTTPStatus != http.StatusForbidden || pe.Message != DebuggerPortBlockedMessage {
			t.Errorf("ValidateConsoleShareTarget(%q) = %v, want 403 %q", target, err, DebuggerPortBlockedMessage)
		}
	}

	// 2. Own internal console & proxy ports blocked across ALL loopback aliases (regression for 127.0.0.2 / x.localhost bypass).
	internalTargets := []string{
		"54321",
		"http://127.0.0.1:54321",
		"http://127.0.0.2:54321",
		"http://[::1]:54321",
		"http://x.localhost:54321",
		"http://x.localhost:17420",
	}
	for _, target := range internalTargets {
		_, err := ValidateConsoleShareTarget(target, baseOpts)
		var pe *TargetPolicyError
		if !errors.As(err, &pe) || pe.HTTPStatus != http.StatusForbidden || pe.Code != "internal_port_blocked" {
			t.Errorf("ValidateConsoleShareTarget(%q) = %v, want 403 internal_port_blocked", target, err)
		}
	}

	// 3. Dangerous unauthenticated loopback targets require exact typed confirmation (409 Conflict).
	dangerousCases := []struct {
		target string
		token  string
	}{
		{"6379", "6379"},
		{"http://127.0.0.2:6379", "6379"},
		{"http://[::1]:27017", "27017"},
		{"http://x.localhost:9200", "9200"},
		{"http://127.0.0.1:631", "631"},
		{"http://127.0.0.1:6060", "6060"},
		{"5005", "5005"},
		{"http://127.0.0.2:5005", "5005"},
		{"2379", "2379"},
		{"http://[::1]:2379", "2379"},
		{"http://x.localhost:2379", "2379"},
		{"http://127.0.0.1:8080/debug/pprof", "/debug/pprof"},
		{"http://127.0.0.1:8080/debug/pprof/heap", "/debug/pprof"},
		{"http://127.0.0.1:8080/DEBUG/PPROF", "/debug/pprof"},
		{"http://127.0.0.1:8080/foo/../debug/%70prof", "/debug/pprof"},
	}
	for _, tc := range dangerousCases {
		// Unconfirmed -> 409 Conflict with exact token.
		_, err := ValidateConsoleShareTarget(tc.target, baseOpts)
		var pe *TargetPolicyError
		if !errors.As(err, &pe) || pe.HTTPStatus != http.StatusConflict || pe.ConfirmToken != tc.token {
			t.Errorf("unconfirmed ValidateConsoleShareTarget(%q) = %v, want 409 token=%q", tc.target, err, tc.token)
		}
		// Wrong token -> still 409 Conflict.
		wrongOpts := baseOpts
		wrongOpts.ConfirmDangerousTarget = "wrong"
		if _, err := ValidateConsoleShareTarget(tc.target, wrongOpts); !errors.As(err, &pe) || pe.HTTPStatus != http.StatusConflict {
			t.Errorf("wrong-token ValidateConsoleShareTarget(%q) = %v, want 409", tc.target, err)
		}
		// Exact token -> succeeds.
		okOpts := baseOpts
		okOpts.ConfirmDangerousTarget = tc.token
		got, err := ValidateConsoleShareTarget(tc.target, okOpts)
		if err != nil {
			t.Errorf("confirmed ValidateConsoleShareTarget(%q) unexpected error: %v", tc.target, err)
		}
		if got.DangerousToken != tc.token {
			t.Errorf("confirmed ValidateConsoleShareTarget(%q).DangerousToken = %q, want %q", tc.target, got.DangerousToken, tc.token)
		}
	}

	// 4. Non-loopback IPs, unix://, schemes, credentials, and blocked folders are refused.
	refusedTargets := []string{
		"unix:///var/run/docker.sock",
		"UNIX:///tmp/app.sock",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379",
		"http://user:pass@127.0.0.1:8080",
		"http://0.0.0.0:8080",
		"http://[::]:8080",
		"http://192.168.1.5:8080",
		"http://10.0.0.1:8080",
		"http://172.16.0.1:8080",
		"http://169.254.169.254/latest/meta-data",
		"http://[fe80::1]:8080",
		"http://100.64.0.1:8080",
		"http://metadata.google.internal",
		"http://example.com:8080",
		"http://localhost.evil.com:8080",
		"http://[::1%25lo0]:8080",
		"/",
		homeDir,
		outsideDir,
		"/etc",
		"/var",
		"/proc",
		"/sys",
		"/dev",
		"/root",
		configBase,
		sharesBase,
		hostsBase,
	}
	for _, bad := range refusedTargets {
		if got, err := ValidateConsoleShareTarget(bad, baseOpts); err == nil {
			t.Errorf("ValidateConsoleShareTarget(%q) succeeded with %+v; expected refusal", bad, got)
		}
	}
}

func FuzzValidateConsoleShareTarget(f *testing.F) {
	homeDir := f.TempDir()
	opts := TargetValidationOptions{
		HomeDir:       homeDir,
		InternalPorts: map[int]bool{54321: true},
	}

	seeds := []string{
		"",
		"8080",
		"2375",
		"2376",
		"2379",
		"5005",
		"6379",
		"9222",
		"9229",
		"54321",
		"http://127.0.0.1:8080",
		"http://127.0.0.2:2375",
		"http://[::1]:2375",
		"http://127.0.0.2:9222",
		"http://[::1]:9229",
		"http://x.localhost:9222",
		"http://127.0.0.2:5005",
		"http://[::1]:2379",
		"http://x.localhost:54321",
		"http://127.0.0.1:8080/debug/pprof",
		"http://192.168.1.1:8080",
		"http://169.254.169.254",
		"http://100.64.0.1:8080",
		"http://0.0.0.0:8080",
		"http://user:pass@127.0.0.1:8080",
		"unix:///var/run/docker.sock",
		"file:///etc/passwd",
		"/etc",
		"../../etc",
		"~/.ssh",
		"~/Library",
		"~/AppData",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		res, err := ValidateConsoleShareTarget(raw, opts)
		if err != nil {
			return
		}
		if res.Folder {
			// Must never accept homeDir itself or anything outside homeDir.
			if res.Target == homeDir || !withinRoot(homeDir, res.Target) {
				t.Fatalf("folder target escaped homeDir: %q (home=%q)", res.Target, homeDir)
			}
			return
		}
		// URL invariants: must never allow Docker TCP API, debugger ports, internal ports, or non-loopback targets.
		if res.Port == 2375 || res.Port == 2376 || res.Port == 9222 || res.Port == 9229 {
			t.Fatalf("hard-blocked port %d slipped through for %q -> %q", res.Port, raw, res.Target)
		}
		if opts.InternalPorts[res.Port] {
			t.Fatalf("internal port %d slipped through for %q -> %q", res.Port, raw, res.Target)
		}
		if targetPort(res.Target) != res.Port {
			t.Fatalf("targetPort mismatch: targetPort(%q)=%d != res.Port=%d", res.Target, targetPort(res.Target), res.Port)
		}
	})
}
