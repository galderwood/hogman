//go:build !ts_omit_peerapiserver

package tsnetguard

// Hogman binaries embedding Tailscale must always be built with
// -tags ts_omit_peerapiserver so embedded Tailscale never opens a PeerAPI TCP
// listener on host interfaces or bypasses the WireGuard packet filter.
var _ = hogmanMustBuildWith_ts_omit_peerapiserver
