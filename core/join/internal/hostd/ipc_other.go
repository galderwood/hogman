//go:build !unix

package hostd

import (
	"errors"
	"net"
)

func listenUnixPrivate(string) (net.Listener, error) {
	return nil, errors.New("hostd: unix sockets unavailable on this platform")
}

func verifyUnixSocketPath(string) error {
	return errors.New("hostd: unix sockets unavailable on this platform")
}
