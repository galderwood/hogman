//go:build !darwin

package platform

import "github.com/galderwood/hogman/core/join/internal/state"

func DetectSystemProxyState(_ []*state.AgentConfig) SystemProxyState {
	return SystemProxyState{}
}
