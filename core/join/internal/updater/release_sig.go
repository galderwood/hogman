package updater

import (
	"crypto/ed25519"
	"crypto/mldsa"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
)

// ReleaseSigContext is the FIPS 204 domain-separation context string for
// galderwood/hogman client release manifests.
const ReleaseSigContext = releasesig.ReleaseSigContext

// testKeyringsFn is an unexported test-only hook set exclusively by *_test.go
// inside package updater so Run() tests can exercise full dual-signature
// verification with ephemeral keys without holding production private keys.
var testKeyringsFn func() ([]ed25519.PublicKey, []*mldsa.PublicKey, error)

func ActiveReleaseKeyrings() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
	if testKeyringsFn != nil {
		return testKeyringsFn()
	}
	return releasesig.ActiveReleaseKeyrings()
}
