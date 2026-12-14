package penacme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
)

var DefaultBackoff = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	45 * time.Second,
	2 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	30 * time.Minute,
	time.Hour,
}

const (
	DefaultMaxInProcessWait     = 30 * time.Second
	DefaultMaxInProcessAttempts = 3
)

// nonInteractiveACMEIssuer forces non-interactive PreCheck on initial
// synchronous CertMagic calls when ACME_EMAIL is empty and no account exists
// in storage yet, so an empty contact email never prompts os.Stdin.
type nonInteractiveACMEIssuer struct {
	*certmagic.ACMEIssuer
}

func (n nonInteractiveACMEIssuer) PreCheck(ctx context.Context, names []string, _ bool) error {
	return n.ACMEIssuer.PreCheck(ctx, names, false)
}

// HasStoredACMEAccount reports whether CertMagic storage already holds a
// registration (.json) and private key (.key) under acme/<issuerKey>/users.
// When present (all renewals), CertMagic's setEmail finds gotRecentEmail=true
// and never prompts os.Stdin even when ACME_EMAIL is empty.
func HasStoredACMEAccount(ctx context.Context, storage certmagic.Storage, issuerKey string) bool {
	if storage == nil || issuerKey == "" {
		return false
	}
	usersPrefix := path.Join("acme", certmagic.StorageKeys.Safe(issuerKey), "users")
	entries, err := storage.List(ctx, usersPrefix, false)
	if err != nil || len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		info, err := storage.Stat(ctx, entry)
		if err != nil || info.IsTerminal {
			continue
		}
		files, err := storage.List(ctx, entry, false)
		if err != nil {
			continue
		}
		var hasJSON, hasKey bool
		for _, f := range files {
			if strings.HasSuffix(f, ".json") {
				hasJSON = true
			}
			if strings.HasSuffix(f, ".key") {
				hasKey = true
			}
		}
		if hasJSON && hasKey {
			return true
		}
	}
	return false
}

// syncIssuer returns the bare *certmagic.ACMEIssuer whenever PreCheck cannot
// prompt os.Stdin (non-empty Email or an existing ACME account in storage),
// preserving CertMagic's concrete issuer.(*ACMEIssuer) type assertion that
// attaches ARI "replaces" on synchronous renewals.
func syncIssuer(ctx context.Context, storage certmagic.Storage, iss *certmagic.ACMEIssuer) certmagic.Issuer {
	if strings.TrimSpace(iss.Email) != "" || HasStoredACMEAccount(ctx, storage, iss.IssuerKey()) {
		return iss
	}
	return nonInteractiveACMEIssuer{iss}
}

func defaultACMEWait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// CertManager obtains, caches, renews, and fails over public ACME certificates
// for a single pen hostname using DNS-01 over the pen mesh.
type CertManager struct {
	cfg     ACMEConfig
	host    string
	storage certmagic.Storage
	solver  acmez.Solver
	roots   *x509.CertPool
	logger  *zap.Logger
	slogger *slog.Logger
	cache   *certmagic.Cache

	primaryCfg  *certmagic.Config
	primaryIss  *certmagic.ACMEIssuer
	fallbackCfg *certmagic.Config
	fallbackIss *certmagic.ACMEIssuer

	renewMu              sync.Mutex
	accountMu            sync.Mutex
	closeOnce            sync.Once
	failoverCh           chan struct{}
	backoff              []time.Duration
	maxInProcessWait     time.Duration
	maxInProcessAttempts int
	now                  func() time.Time
	waitFn               func(context.Context, time.Duration) error
}

// Manager is an alias for CertManager.
type Manager = CertManager

func validateACMECAURL(label, raw string) error {
	return acmeutil.ValidateCAURL(label, raw)
}

// NewManager constructs a CertManager (alias for NewCertManager).
func NewManager(cfg ACMEConfig) (*Manager, error) {
	return NewCertManager(cfg)
}

// NewCertManager constructs a CertManager for a single hostname within cfg.Zone.
func NewCertManager(cfg ACMEConfig) (*CertManager, error) {
	cfg.Zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Zone)), ".")
	cfg.Host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Host)), ".")
	if cfg.Zone == "" || cfg.Host == "" {
		return nil, errors.New("acme: zone and host are required")
	}
	if cfg.AdminProofSigner != nil {
		parentZone, ok := acmeutil.PensParentZone(cfg.Zone)
		if !ok {
			return nil, fmt.Errorf("acme: zone %q has no valid pens parent zone for admin host", cfg.Zone)
		}
		label, cutOK := strings.CutSuffix(cfg.Host, "."+parentZone)
		if !cutOK || !acmeutil.ValidAdminLabel(label) {
			return nil, fmt.Errorf("acme: admin host %q must be admin-<id>.%s", cfg.Host, parentZone)
		}
	} else if !strings.HasSuffix(cfg.Host, "."+cfg.Zone) {
		return nil, fmt.Errorf("acme: host %q is outside zone %q", cfg.Host, cfg.Zone)
	}
	if cfg.StorageDir == "" {
		return nil, errors.New("acme: storage directory is required")
	}
	if cfg.RetryStateDir == "" {
		cfg.RetryStateDir = cfg.StorageDir
	}
	if cfg.HTTPClient == nil {
		return nil, errors.New("acme: HTTP client is required")
	}
	if cfg.PrimaryCA == "" {
		cfg.PrimaryCA = certmagic.LetsEncryptProductionCA
	}
	if err := validateACMECAURL("primary CA URL", cfg.PrimaryCA); err != nil {
		return nil, err
	}
	if cfg.FallbackCA != "" {
		if err := validateACMECAURL("fallback CA URL", cfg.FallbackCA); err != nil {
			return nil, err
		}
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	var roots *x509.CertPool
	if cfg.CARootFile != "" {
		raw, err := os.ReadFile(cfg.CARootFile)
		if err != nil {
			return nil, fmt.Errorf("read HOGMAN_ACME_CA_ROOT %s: %w", cfg.CARootFile, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("HOGMAN_ACME_CA_ROOT %s contains no valid PEM certificate", cfg.CARootFile)
		}
	}
	if err := os.MkdirAll(cfg.StorageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ACME storage dir: %w", err)
	}

	logger := zap.NewNop()
	slogger := cfg.Logger
	if slogger == nil {
		slogger = fsutil.DaemonLogger()
	}
	var dnsProvider *MeshTXTProvider
	if cfg.AdminProofSigner != nil {
		dnsProvider = NewAdminMeshTXTProvider(cfg.HTTPClient, cfg.Zone, cfg.Host, cfg.AdminProofSigner)
	} else {
		dnsProvider = NewMeshTXTProvider(cfg.HTTPClient, cfg.Zone)
	}
	m := &CertManager{
		cfg:     cfg,
		host:    cfg.Host,
		storage: &certmagic.FileStorage{Path: cfg.StorageDir},
		solver: dns01GateSolver{
			inner: &certmagic.DNS01Solver{
				DNSManager: certmagic.DNSManager{
					DNSProvider:        dnsProvider,
					TTL:                60 * time.Second,
					PropagationDelay:   cfg.PropagationDelay,
					PropagationTimeout: cfg.PropagationTimeout,
					Resolvers:          cfg.Resolvers,
					Logger:             logger,
				},
			},
		},
		roots:                roots,
		logger:               logger,
		slogger:              slogger,
		failoverCh:           make(chan struct{}, 1),
		backoff:              append([]time.Duration(nil), DefaultBackoff...),
		maxInProcessWait:     DefaultMaxInProcessWait,
		maxInProcessAttempts: DefaultMaxInProcessAttempts,
		now:                  time.Now,
		waitFn:               defaultACMEWait,
	}

	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: m.GetConfigForCert,
		Logger:           logger,
	})
	m.primaryCfg, m.primaryIss = m.newManagedConfig(cfg.PrimaryCA, false)
	if cfg.FallbackCA != "" {
		m.fallbackCfg, m.fallbackIss = m.newManagedConfig(cfg.FallbackCA, true)
	}
	return m, nil
}

func (m *CertManager) Close() {
	m.closeOnce.Do(func() {
		if m.cache != nil {
			m.cache.Stop()
		}
	})
}

func (m *CertManager) TLSConfig() *tls.Config {
	return m.primaryCfg.TLSConfig()
}

// GetCertificate satisfies tls.Config.GetCertificate from the managed CertMagic cache.
func (m *CertManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.primaryCfg.GetCertificate(hello)
}

// Accessors for internal wrapper packages (such as share) and tests.
func (m *CertManager) Config() ACMEConfig                    { return m.cfg }
func (m *CertManager) Host() string                          { return m.host }
func (m *CertManager) Storage() certmagic.Storage            { return m.storage }
func (m *CertManager) PrimaryConfig() *certmagic.Config      { return m.primaryCfg }
func (m *CertManager) PrimaryIssuer() *certmagic.ACMEIssuer  { return m.primaryIss }
func (m *CertManager) FallbackConfig() *certmagic.Config     { return m.fallbackCfg }
func (m *CertManager) FallbackIssuer() *certmagic.ACMEIssuer { return m.fallbackIss }
func (m *CertManager) FailoverChan() chan struct{}           { return m.failoverCh }

// SetHooks configures test/wrapper clock, wait, and retry parameters.
func (m *CertManager) SetHooks(
	now func() time.Time,
	waitFn func(context.Context, time.Duration) error,
	backoff []time.Duration,
	maxInProcessWait time.Duration,
	maxInProcessAttempts int,
) {
	m.now = now
	m.waitFn = waitFn
	if len(backoff) > 0 {
		m.backoff = backoff
	}
	m.maxInProcessWait = maxInProcessWait
	m.maxInProcessAttempts = maxInProcessAttempts
}

func (m *CertManager) newManagedConfig(caURL string, withEAB bool) (*certmagic.Config, *certmagic.ACMEIssuer) {
	var cfg *certmagic.Config
	onEvent := func(ctx context.Context, event string, data map[string]any) error {
		switch event {
		case "cert_obtained":
			ident, _ := data["identifier"].(string)
			certPath, _ := data["certificate_path"].(string)
			if ident != "" && certPath != "" {
				m.recordIssuedSerial(ctx, ident, certPath)
			}
		case "cert_failed":
			renewal, _ := data["renewal"].(bool)
			errVal, _ := data["error"].(error)
			if renewal && caURL == m.cfg.PrimaryCA && m.fallbackCfg != nil && ShouldFailoverACME(errVal) {
				select {
				case m.failoverCh <- struct{}{}:
				default:
				}
			}
		}
		return nil
	}

	cfg = certmagic.New(m.cache, certmagic.Config{
		Storage:   m.storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnEvent:   onEvent,
		Logger:    m.logger,
	})
	tmpl := certmagic.ACMEIssuer{
		CA:                      caURL,
		Email:                   m.cfg.Email,
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		DNS01Solver:             m.solver,
		TrustedRoots:            m.roots,
		Logger:                  m.logger,
	}
	if withEAB {
		tmpl.NewAccountFunc = func(ctx context.Context, iss *certmagic.ACMEIssuer, acct acme.Account) (acme.Account, error) {
			m.accountMu.Lock()
			defer m.accountMu.Unlock()
			var pair struct {
				KID        string `json:"kid"`
				HMACB64URL string `json:"hmac_b64url"`
				Contact    string `json:"contact"`
			}
			if _, err := penapi.HomeAPICtx(ctx, m.cfg.HTTPClient, m.cfg.Zone, http.MethodPost, "/acme/eab", nil, &pair); err != nil {
				return acct, err
			}
			if strings.TrimSpace(pair.KID) == "" || strings.TrimSpace(pair.HMACB64URL) == "" {
				return acct, errors.New("registrar returned incomplete EAB credentials")
			}
			iss.ExternalAccount = &acme.EAB{
				KeyID:  pair.KID,
				MACKey: pair.HMACB64URL,
			}
			if len(acct.Contact) == 0 {
				acct.Contact = FallbackContact(pair.Contact)
			}
			return acct, nil
		}
	}
	iss := certmagic.NewACMEIssuer(cfg, tmpl)
	cfg.Issuers = []certmagic.Issuer{iss}
	return cfg, iss
}

func (m *CertManager) NewSyncConfig(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) *certmagic.Config {
	var onEvent func(context.Context, string, map[string]any) error
	if cfg != nil && cfg.OnEvent != nil {
		onEvent = func(ctx context.Context, event string, data map[string]any) error {
			if event != "cert_obtained" {
				return nil
			}
			return cfg.OnEvent(ctx, event, data)
		}
	}
	return certmagic.New(m.cache, certmagic.Config{
		Storage:   m.storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnEvent:   onEvent,
		Logger:    m.logger,
		Issuers:   []certmagic.Issuer{syncIssuer(ctx, m.storage, iss)},
	})
}

func (m *CertManager) evictCachedCert(issuerKey string) {
	if m.cache == nil || issuerKey == "" {
		return
	}
	m.cache.RemoveManaged([]certmagic.SubjectIssuer{{
		Subject:   m.host,
		IssuerKey: issuerKey,
	}})
}

func (m *CertManager) syncCert(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) error {
	// Serialize one-time initial ACME account creation across concurrent callers
	// sharing storage so two first-time callers never race to register separate
	// accounts with the CA.
	if !HasStoredACMEAccount(ctx, m.storage, iss.IssuerKey()) {
		lockKey := "hogman_acme_account_" + certmagic.StorageKeys.Safe(iss.IssuerKey())
		if err := m.storage.Lock(ctx, lockKey); err != nil {
			return fmt.Errorf("lock ACME account init: %w", err)
		}
		defer func() { _ = m.storage.Unlock(context.Background(), lockKey) }()
		if m.storageCertFresh(ctx, iss.IssuerKey()) {
			return nil
		}
	}
	syncCfg := m.NewSyncConfig(ctx, cfg, iss)
	if m.storageHasPair(ctx, iss.IssuerKey()) {
		return syncCfg.RenewCertSync(ctx, m.host, false)
	}
	return syncCfg.ManageSync(ctx, []string{m.host})
}

func (m *CertManager) storageHasPair(ctx context.Context, issuerKey string) bool {
	return m.storage.Exists(ctx, certmagic.StorageKeys.SiteCert(issuerKey, m.host)) &&
		m.storage.Exists(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, m.host))
}

// storageCertFresh inspects the stored leaf certificate without loading it into
// the in-memory TLS cache, returning true only when the cert/key pair exists,
// is currently valid, and has more than one-third of its lifetime remaining.
func (m *CertManager) storageCertFresh(ctx context.Context, issuerKey string) bool {
	if !m.storageHasPair(ctx, issuerKey) {
		return false
	}
	raw, err := m.storage.Load(ctx, certmagic.StorageKeys.SiteCert(issuerKey, m.host))
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	// Match certmagic.Certificate.NeedsRenewal, which evaluates cert validity
	// against wall-clock time (m.now is only for the retry backoff clock).
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	remaining := leaf.NotAfter.Sub(now)
	return lifetime > 0 && remaining > lifetime/3
}

func (m *CertManager) GetConfigForCert(_ certmagic.Certificate) (*certmagic.Config, error) {
	ctx := context.Background()
	if m.fallbackCfg != nil && m.fallbackIss != nil &&
		!m.storageCertFresh(ctx, m.primaryIss.IssuerKey()) &&
		m.storageCertFresh(ctx, m.fallbackIss.IssuerKey()) {
		return m.fallbackCfg, nil
	}
	return m.primaryCfg, nil
}

func (m *CertManager) EnsureCachedLocked(ctx context.Context) bool {
	if m.storageCertFresh(ctx, m.primaryIss.IssuerKey()) {
		if _, err := m.primaryCfg.CacheManagedCertificate(ctx, m.host); err == nil {
			return true
		}
	}
	if m.fallbackCfg != nil && m.fallbackIss != nil && m.storageCertFresh(ctx, m.fallbackIss.IssuerKey()) {
		if _, err := m.fallbackCfg.CacheManagedCertificate(ctx, m.host); err == nil {
			return true
		}
	}
	return false
}

func (m *CertManager) ensureCached(ctx context.Context) bool {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	return m.EnsureCachedLocked(ctx)
}

func (m *CertManager) Log() *slog.Logger {
	if m != nil && m.slogger != nil {
		return m.slogger
	}
	return slog.Default()
}

func (m *CertManager) backoffSchedule() []time.Duration {
	if len(m.backoff) > 0 {
		return m.backoff
	}
	return DefaultBackoff
}

func (m *CertManager) backoffDelay(failures int) time.Duration {
	sched := m.backoffSchedule()
	idx := failures - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sched) {
		idx = len(sched) - 1
	}
	return sched[idx]
}

func (m *CertManager) maxBackoff() time.Duration {
	sched := m.backoffSchedule()
	return sched[len(sched)-1]
}

func (m *CertManager) currentTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *CertManager) CappedWait(st RetryState) time.Duration {
	now := m.currentTime()
	if !now.Before(st.NextAttempt) {
		return 0
	}
	wait := st.NextAttempt.Sub(now)
	maxWait := m.maxBackoff()
	if st.ExplicitRetryAfter && acmeutil.DuplicateCertMaxRetryDelay > maxWait {
		maxWait = acmeutil.DuplicateCertMaxRetryDelay
	}
	if wait > maxWait {
		return maxWait
	}
	return wait
}

func (m *CertManager) wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if m.waitFn != nil {
		return m.waitFn(ctx, d)
	}
	return defaultACMEWait(ctx, d)
}

// Ensure loads a valid cached certificate from storage or obtains one via
// DNS-01 from the primary CA, failing over with lazy EAB only on CA outages or
// rate limits.
func (m *CertManager) Ensure(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	if m.EnsureCachedLocked(ctx) {
		m.clearRetryState()
		return nil
	}

	err := m.syncCert(ctx, m.primaryCfg, m.primaryIss)
	if err == nil {
		if m.fallbackIss != nil {
			m.evictCachedCert(m.fallbackIss.IssuerKey())
		}
		_, _ = m.primaryCfg.CacheManagedCertificate(ctx, m.host)
		m.clearRetryState()
		return nil
	}
	if m.fallbackCfg == nil || !ShouldFailoverACME(err) {
		return err
	}

	m.Log().Warn("acme: primary CA failed; failing over to fallback CA", "host", m.host, "err", err)
	fbErr := m.syncCert(ctx, m.fallbackCfg, m.fallbackIss)
	if fbErr != nil {
		return fmt.Errorf("primary failed (%w); fallback failed: %v", err, fbErr)
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	_, _ = m.fallbackCfg.CacheManagedCertificate(ctx, m.host)
	m.clearRetryState()
	return nil
}

func isRegistrarCapErr(err error) bool {
	var me *penapi.HomeAPIError
	return errors.As(err, &me) && me.Status == http.StatusTooManyRequests
}

func IsNonRetryableCertErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var me *penapi.HomeAPIError
	if errors.As(err, &me) {
		switch me.Status {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
			http.StatusConflict:
			return true
		}
	}
	var prob acme.Problem
	if errors.As(err, &prob) {
		return !ShouldFailoverACME(err) && (prob.Status == http.StatusBadRequest || prob.Status == http.StatusForbidden)
	}
	return false
}

// EnsureWithBackoff obtains or loads a certificate with persistent exponential
// backoff in RetryStateDir/retry.json so validation failures or service restarts
// do not hammer the CA.
func (m *CertManager) EnsureWithBackoff(ctx context.Context) error {
	if m.ensureCached(ctx) {
		m.clearRetryState()
		return nil
	}

	st := m.loadRetryState()
	if !st.NextAttempt.IsZero() {
		if wait := m.CappedWait(st); wait > 0 {
			m.Log().Info("acme: backing off certificate retry",
				"host", m.host, "wait", wait.Round(time.Second), "until", st.NextAttempt.UTC().Format(time.RFC3339))
			if err := m.wait(ctx, wait); err != nil {
				return err
			}
		}
	}

	maxAttempts := 1
	if st.Failures == 0 && m.maxInProcessAttempts > 1 {
		maxAttempts = m.maxInProcessAttempts
	}

	var last error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := m.Ensure(ctx)
		if err == nil {
			m.clearRetryState()
			return nil
		}
		last = err
		if ctx.Err() != nil {
			return last
		}
		if isRegistrarCapErr(last) {
			delay := m.maxBackoff()
			st.Failures++
			st.NextAttempt = m.currentTime().UTC().Add(delay)
			st.ExplicitRetryAfter = false
			m.saveRetryState(st)
			m.Log().Warn("acme: registrar certificate limit reached",
				"host", m.host, "err", last, "next_retry", delay)
			return last
		}
		if isDuplicateCertRateLimitErr(last) {
			delay := duplicateCertRetryDelay(last, m.currentTime())
			if minWait := m.maxBackoff(); delay < minWait {
				delay = minWait
			}
			st.Failures++
			st.NextAttempt = m.currentTime().UTC().Add(delay)
			st.ExplicitRetryAfter = true
			m.saveRetryState(st)
			m.Log().Error("acme: duplicate-certificate rate limit reached; skipping fallback CA",
				"host", m.host, "err", last, "next_retry", delay)
			return last
		}
		if isTooManyFailedAuthErr(last) {
			delay := failedAuthRetryDelay(last, m.currentTime())
			st.Failures++
			st.NextAttempt = m.currentTime().UTC().Add(delay)
			st.ExplicitRetryAfter = true
			m.saveRetryState(st)
			m.Log().Error("acme: too many failed authorizations; backing off without fallback CA",
				"host", m.host, "err", last, "next_retry", delay)
			return last
		}
		if IsNonRetryableCertErr(last) {
			return last
		}

		st.Failures++
		delay := m.backoffDelay(st.Failures)
		st.NextAttempt = m.currentTime().UTC().Add(delay)
		st.ExplicitRetryAfter = false
		m.saveRetryState(st)

		if attempt+1 >= maxAttempts || (m.maxInProcessWait > 0 && delay > m.maxInProcessWait) {
			m.Log().Warn("acme: certificate failed", "host", m.host, "err", last, "next_retry", delay)
			return last
		}
		m.Log().Warn("acme: certificate failed; retrying", "host", m.host, "err", last, "retry_in", delay)
		if err := m.wait(ctx, delay); err != nil {
			return err
		}
	}
	return last
}

// RunFailoverLoop watches for background primary renewal failures that qualify
// for failover and obtains a replacement certificate from the fallback CA.
func (m *CertManager) RunFailoverLoop(ctx context.Context) {
	if m.fallbackCfg == nil {
		<-ctx.Done()
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.failoverCh:
			m.renewMu.Lock()
			if err := m.syncCert(ctx, m.fallbackCfg, m.fallbackIss); err != nil {
				m.Log().Warn("acme: fallback renewal failed", "host", m.host, "err", err)
			} else {
				m.evictCachedCert(m.primaryIss.IssuerKey())
				_, _ = m.fallbackCfg.CacheManagedCertificate(ctx, m.host)
			}
			m.renewMu.Unlock()

			if err := m.wait(ctx, time.Minute); err != nil {
				return
			}
		}
	}
}

// FallbackContact turns the operator contact handed out with a fallback EAB
// into an ACME contact URI.
func FallbackContact(addr string) []string {
	return acmeutil.FallbackContact(addr)
}
