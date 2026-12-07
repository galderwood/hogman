//go:build darwin

package nativehost

import (
	"encoding/binary"
	"testing"
)

func TestParseDarwinProcArgs2Layout(t *testing.T) {
	t.Parallel()
	var buf []byte
	buf = binary.NativeEndian.AppendUint32(buf, 2)
	buf = append(buf, "/tmp/bin/hogman-native-host"...)
	buf = append(buf, 0, 0, 0, 0)
	buf = append(buf, "/tmp/bin/hogman-native-host"...)
	buf = append(buf, 0)
	buf = append(buf, "chrome-extension://abc/"...)
	buf = append(buf, 0)

	exe, argv0, ok := parseDarwinProcArgs2(buf)
	if !ok || exe != "/tmp/bin/hogman-native-host" || argv0 != "/tmp/bin/hogman-native-host" {
		t.Fatalf("parseDarwinProcArgs2 = (%q, %q, %v)", exe, argv0, ok)
	}
}
