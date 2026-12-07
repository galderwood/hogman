//go:build linux

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"syscall"
)

type uidOnlyListener struct {
	net.Listener
	allowedUID uint32
	logger     *slog.Logger
}

func wrapAdminUIDListener(ln net.Listener, allowedUID uint32, logger *slog.Logger) net.Listener {
	return &uidOnlyListener{
		Listener:   ln,
		allowedUID: allowedUID,
		logger:     logger,
	}
}

func (l *uidOnlyListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := unixPeerUID(c)
		if err != nil || uid != l.allowedUID {
			if l.logger != nil {
				l.logger.Warn("rejected unauthorized admin stats socket caller", "uid", uid, "want", l.allowedUID, "err", err)
			}
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func unixPeerUID(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		uid  uint32
		cerr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, gerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if gerr != nil {
			cerr = gerr
			return
		}
		if cred == nil {
			cerr = fmt.Errorf("nil SO_PEERCRED ucred")
			return
		}
		uid = cred.Uid
	}); err != nil {
		return 0, err
	}
	return uid, cerr
}
