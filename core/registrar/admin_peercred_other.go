//go:build !linux && !darwin

package main

import (
	"log/slog"
	"net"
)

type denyAllListener struct {
	net.Listener
}

func wrapAdminUIDListener(ln net.Listener, _ uint32, _ *slog.Logger) net.Listener {
	return &denyAllListener{Listener: ln}
}

func (l *denyAllListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		_ = c.Close()
	}
}
