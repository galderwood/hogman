//go:build !unix

package agent

import (
	"errors"
	"net"
)

func listenUnixPrivate(string) (net.Listener, error) {
	return nil, errors.New("unix sockets unavailable on this platform")
}
