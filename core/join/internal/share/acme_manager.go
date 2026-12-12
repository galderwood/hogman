package share

import (
	"context"
	"crypto/tls"
	"log/slog"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/galderwood/hogman/core/join/internal/penacme"
)

// CertManager obtains, caches, renews, and fails over public ACME certificates
// for a single share hostname using DNS-01 over the pen mesh.
// Core ACME logic lives in core/join/internal/penacme.
type CertManager struct {
	inner *penacme.CertManager

	// Mirrored fields retained for same-package acme_storage.go and unit test hooks.
	cfg                  ACMEConfig
	host                 string
	storage              certmagic.Storage
	slogger              *slog.Logger
	primaryCfg           *certmagic.Config
	primaryIss           *certmagic.ACMEIssuer
	fallbackCfg          *certmagic.Config
	fallbackIss          *certmagic.ACMEIssuer
	failoverCh           chan struct{}
	backoff              []time.Duration
	maxInProcessWait     time.Duration
	maxInProcessAttempts int
	now                  func() time.Time
	waitFn               func(context.Context, time.Duration) error
}

func NewCertManager(cfg ACMEConfig) (*CertManager, error) {
	inner, err := penacme.NewCertManager(cfg)
	if err != nil {
		return nil, err
	}
	return &CertManager{
		inner:                inner,
		cfg:                  inner.Config(),
		host:                 inner.Host(),
		storage:              inner.Storage(),
		slogger:              inner.Log(),
		primaryCfg:           inner.PrimaryConfig(),
		primaryIss:           inner.PrimaryIssuer(),
		fallbackCfg:          inner.FallbackConfig(),
		fallbackIss:          inner.FallbackIssuer(),
		failoverCh:           inner.FailoverChan(),
		backoff:              append([]time.Duration(nil), penacme.DefaultBackoff...),
		maxInProcessWait:     penacme.DefaultMaxInProcessWait,
		maxInProcessAttempts: penacme.DefaultMaxInProcessAttempts,
	}, nil
}

func (m *CertManager) syncHooks() {
	m.inner.SetHooks(m.now, m.waitFn, m.backoff, m.maxInProcessWait, m.maxInProcessAttempts)
}

func (m *CertManager) Close() {
	m.inner.Close()
}

func (m *CertManager) TLSConfig() *tls.Config {
	return m.inner.TLSConfig()
}

func (m *CertManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.inner.GetCertificate(hello)
}

func (m *CertManager) Ensure(ctx context.Context) error {
	m.syncHooks()
	return m.inner.Ensure(ctx)
}

func (m *CertManager) EnsureWithBackoff(ctx context.Context) error {
	m.syncHooks()
	return m.inner.EnsureWithBackoff(ctx)
}

func (m *CertManager) RunFailoverLoop(ctx context.Context) {
	m.syncHooks()
	m.inner.RunFailoverLoop(ctx)
}

func (m *CertManager) newSyncConfig(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) *certmagic.Config {
	return m.inner.NewSyncConfig(ctx, cfg, iss)
}

func (m *CertManager) getConfigForCert(cert certmagic.Certificate) (*certmagic.Config, error) {
	return m.inner.GetConfigForCert(cert)
}

func (m *CertManager) ensureCachedLocked(ctx context.Context) bool {
	return m.inner.EnsureCachedLocked(ctx)
}

func (m *CertManager) cappedWait(st acmeRetryState) time.Duration {
	m.syncHooks()
	return m.inner.CappedWait(penacme.RetryState{
		Failures:           st.Failures,
		NextAttempt:        st.NextAttempt,
		ExplicitRetryAfter: st.ExplicitRetryAfter,
	})
}

func (m *CertManager) log() *slog.Logger {
	if m != nil && m.slogger != nil {
		return m.slogger
	}
	return slog.Default()
}

func hasStoredACMEAccount(ctx context.Context, storage certmagic.Storage, issuerKey string) bool {
	return penacme.HasStoredACMEAccount(ctx, storage, issuerKey)
}

func IsNonRetryableCertErr(err error) bool {
	return penacme.IsNonRetryableCertErr(err)
}

func FallbackContact(addr string) []string {
	return penacme.FallbackContact(addr)
}
