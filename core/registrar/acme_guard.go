//go:build ts_omit_acme

package main

// Registrar embeds tsnet which requires Tailscale's acme support; never build
// with ts_omit_acme.
var _ = registrarMustNotBuildWith_ts_omit_acme
