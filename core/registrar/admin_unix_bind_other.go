//go:build !unix

package main

import (
	"errors"
	"log/slog"
	"net"
)

func openAdminSocketWithUID(sockPath string, _ uint32, _ *slog.Logger) (net.Listener, func(), error) {
	p, err := validateAdminSocketPath(sockPath)
	if err != nil {
		return nil, nil, err
	}
	if p == "" {
		return nil, func() {}, nil
	}
	return nil, nil, errors.New("ADMIN_SOCKET requires a unix platform")
}
