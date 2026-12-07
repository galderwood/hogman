//go:build !hogman_e2e_sigkeys

package releasesig

// UsingE2ETestKeys reports whether this binary was compiled with the E2E-only
// hogman_e2e_sigkeys build tag. Production builds always return false.
func UsingE2ETestKeys() bool { return false }

func activeReleaseKeyringsPEM() (edPEM, pqPEM []byte, err error) {
	return []byte(PinnedReleaseEd25519PubKeysPEM), []byte(PinnedReleaseMLDSA87PubKeysPEM), nil
}
