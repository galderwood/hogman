// Package tsnetguard enforces compile-time Tailscale feature-tag invariants
// (PeerAPI omitted, baked roots retained) and disables Tailscale logtail
// uploads at process init for every Hogman binary that embeds Tailscale/tsnet.
package tsnetguard

import "tailscale.com/envknob"

// Hogman never sends logs to Tailscale Inc. The embedded Tailscale node uploads
// its internal logs to log.tailscale.com by default; opting out here before any
// tsnet/LocalBackend starts keeps every log local (no telemetry destination).
func init() { envknob.SetNoLogsNoSupport() }
