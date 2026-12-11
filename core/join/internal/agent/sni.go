package agent

import (
	"io"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

const (
	// MaxClientHelloBytes caps the total TLS ClientHello bytes buffered while
	// extracting SNI on a Pen Lock-enabled proxy tunnel.
	MaxClientHelloBytes = penlock.MaxClientHelloBytes

	// SNIPeekTimeout bounds how long the CONNECT proxy waits for a client to
	// deliver a complete TLS ClientHello before failing closed.
	SNIPeekTimeout = penlock.SNIPeekTimeout
)

// ParseClientHelloSNI delegates to the shared pure-stdlib parser in penlock.
func ParseClientHelloSNI(data []byte) (sni string, needMore bool, err error) {
	return penlock.ParseClientHelloSNI(data)
}

// PeekClientHelloSNI delegates to the shared pure-stdlib TLS ClientHello peeker in penlock.
func PeekClientHelloSNI(r io.Reader, setDeadline func(time.Time) error) (sni string, buffered []byte, err error) {
	return penlock.PeekClientHelloSNI(r, setDeadline)
}
