//go:build darwin

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"
)

func verifySameUserLoopbackTCPPeer(remoteAddr, localAddr net.Addr) error {
	peerIP, peerPort, serverIP, serverPort, err := parseLoopbackTCPTuple(remoteAddr, localAddr)
	if err != nil {
		return err
	}
	myUID := os.Getuid()
	peerHP := net.JoinHostPort(peerIP.String(), strconv.Itoa(int(peerPort)))
	serverHP := net.JoinHostPort(serverIP.String(), strconv.Itoa(int(serverPort)))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/lsof",
		"-nP",
		"-a",
		"-u", strconv.Itoa(myUID),
		"-iTCP@"+peerHP,
		"-sTCP:ESTABLISHED",
		"-F", "pun",
	)
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("lsof peer verification timed out: %w", ctx.Err())
		}
		// lsof exits non-zero when no matching open files exist for this UID.
		return fmt.Errorf("loopback TCP peer verification failed: %w", err)
	}
	if !matchLsofEstablishedPeer(out, myUID, peerHP, serverHP) {
		return errors.New("loopback TCP peer does not belong to agent user")
	}
	return nil
}
