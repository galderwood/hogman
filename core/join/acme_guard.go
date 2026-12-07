//go:build ts_omit_acme

package main

// Hogman embeds tsnet which requires Tailscale's acme support; never build
// with ts_omit_acme.
var _ = hogmanMustNotBuildWith_ts_omit_acme
