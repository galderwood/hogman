//go:build windows

package hostd

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isUDPMsgTooLong reports whether a loopback UDP Read returned Windows
// WSAEMSGSIZE because the local game server sent a datagram larger than the
// read buffer. Dropping the oversized datagram instead of tearing down the
// flow avoids killing active sessions on large MTU probes (e.g. RakNet 1492B).
func isUDPMsgTooLong(err error) bool {
	return errors.Is(err, windows.WSAEMSGSIZE)
}
