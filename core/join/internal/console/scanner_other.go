//go:build !darwin && !linux

package console

import (
	"context"

	"github.com/galderwood/hogman/core/join/internal/share"
)

// DiscoverLocalServers falls back to Hogman's cross-platform loopback port
// prober. Because a TCP connect probe cannot verify whether a listener is bound
// exclusively to loopback or to 0.0.0.0/*, every result is tagged UnknownBind
// so AggregateListeners classifies it as ExposureUnknown (never green loopback).
func DiscoverLocalServers(_ context.Context, excludePorts map[int]bool, shares []ActiveShareRef, _ bool) []LocalServer {
	ports := share.DiscoverLocalPorts(excludePorts)
	raw := make([]RawListener, 0, len(ports))
	for _, p := range ports {
		raw = append(raw, RawListener{
			Process:     p.Label,
			Port:        p.Port,
			IPv6Only:    p.Host == "::1",
			UnknownBind: true,
		})
	}
	return AggregateListeners(raw, excludePorts, shares, true)
}

// DiscoverLocalUDPServers returns an empty slice on platforms without OS
// unconnected UDP socket inspection (connect-probing UDP is unreliable).
func DiscoverLocalUDPServers(_ context.Context, _ map[int]bool, _ bool) []LocalServer {
	return []LocalServer{}
}
