//go:build hogman_e2e_sigkeys

package releasesig

import (
	"encoding/base64"
	"fmt"
)

// Injected ONLY in E2E test builds via -tags=...,hogman_e2e_sigkeys and -ldflags.
// Never compiled into production binaries (guarded by peerapi_test.go).
var (
	e2eEd25519PubKeyB64 string
	e2eMLDSA87PubKeyB64 string
)

// UsingE2ETestKeys reports whether this binary was compiled with the E2E-only
// hogman_e2e_sigkeys build tag.
func UsingE2ETestKeys() bool { return true }

func activeReleaseKeyringsPEM() (edPEM, pqPEM []byte, err error) {
	if e2eEd25519PubKeyB64 == "" && e2eMLDSA87PubKeyB64 == "" {
		return []byte(PinnedReleaseEd25519PubKeysPEM), []byte(PinnedReleaseMLDSA87PubKeysPEM), nil
	}
	if e2eEd25519PubKeyB64 == "" || e2eMLDSA87PubKeyB64 == "" {
		return nil, nil, fmt.Errorf("incomplete E2E release signing key injection")
	}
	edPEM, err = base64.StdEncoding.DecodeString(e2eEd25519PubKeyB64)
	if err != nil {
		return nil, nil, fmt.Errorf("decode E2E Ed25519 public key: %w", err)
	}
	pqPEM, err = base64.StdEncoding.DecodeString(e2eMLDSA87PubKeyB64)
	if err != nil {
		return nil, nil, fmt.Errorf("decode E2E ML-DSA-87 public key: %w", err)
	}
	return edPEM, pqPEM, nil
}
