//go:build linux

package nativehost

import "testing"

func TestParseLinuxCmdlineArgv0(t *testing.T) {
	t.Parallel()
	got := parseLinuxCmdlineArgv0([]byte("/home/user/.config/hogman/bin/hogman-native-host\x00chrome-extension://abc/\x00"))
	if got != "/home/user/.config/hogman/bin/hogman-native-host" {
		t.Fatalf("parseLinuxCmdlineArgv0 = %q", got)
	}
	if parseLinuxCmdlineArgv0(nil) != "" {
		t.Fatal("expected empty string for nil cmdline")
	}
}
