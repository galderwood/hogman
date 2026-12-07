package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
)

// HomeConfig configures certificate issuance and renewal for home.<zone> (or a
// custom Host such as *.gate.<domain>).
type HomeConfig struct {
	Zone               string
	Host               string      // the name to certify; default home.<Zone>
	FileBase           string      // files written are <FileBase>.crt and <FileBase>.key; default "home"
	KeyMode            os.FileMode // file mode for <FileBase>.key; default 0600 (allowed: 0600 or 0640)
	HomeTLSDir         string
	StorageDir         string
	PrimaryCA          string
	FallbackCA         string
	Email              string
	CARootFile         string
	Resolvers          []string
	PropagationDelay   time.Duration
	PropagationTimeout time.Duration
	Backend            Backend
	DNSProvider        certmagic.DNSProvider // overrides Backend if set (self-hosted libdns)
	IsRenewOnly        func() bool           // optional: when true, reuse unexpired cert & cap to 1 issuance
	Logger             *slog.Logger
}

// HomeCertManager obtains and renews home.<zone> via CertMagic and writes
// <FileBase>.crt / <FileBase>.key atomically into HomeTLSDir.
type HomeCertManager struct {
	cfg        HomeConfig
	host       string
	storage    certmagic.Storage
	solver     acmez.Solver
	roots      *x509.CertPool
	zapLogger  *zap.Logger
	slog       *slog.Logger
	cache      *certmagic.Cache
	stopOnce   sync.Once // Run and Close both stop the cache; certmagic panics on a second Stop
	primaryCfg *certmagic.Config
	primaryIss *certmagic.ACMEIssuer

	fallbackCfg *certmagic.Config
	fallbackIss *certmagic.ACMEIssuer

	syncMu          sync.Mutex
	renewMu         sync.Mutex
	certMu          sync.RWMutex
	currentCert     *tls.Certificate
	statusMu        sync.RWMutex
	waitState       string
	waitRetryAt     time.Time
	failoverCh      chan struct{}
	lastCertPEM     []byte
	lastKeyPEM      []byte
	renewWakeIssued bool
}

// NewHomeCertManager builds a certificate manager for cfg.Host (or home.<cfg.Zone>).
func NewHomeCertManager(cfg HomeConfig) (*HomeCertManager, error) {
	cfg.Zone = normalizeFQDN(cfg.Zone)
	cfg.Host = normalizeFQDN(cfg.Host)
	if cfg.Zone == "" && cfg.Host == "" {
		return nil, errors.New("acme: zone is empty")
	}
	host := cfg.Host
	if host == "" {
		host = "home." + cfg.Zone
	}
	if cfg.FileBase == "" {
		cfg.FileBase = "home"
	}
	if cfg.KeyMode == 0 {
		cfg.KeyMode = 0o600
	} else if cfg.KeyMode != 0o600 && cfg.KeyMode != 0o640 {
		return nil, fmt.Errorf("acme: unsupported KeyMode %04o (want 0600 or 0640)", cfg.KeyMode)
	}
	if cfg.HomeTLSDir == "" {
		return nil, errors.New("acme: HOME_TLS_DIR is empty")
	}
	if cfg.StorageDir == "" {
		cfg.StorageDir = "/var/lib/registrar/acme"
	}
	if cfg.PrimaryCA == "" {
		cfg.PrimaryCA = certmagic.LetsEncryptProductionCA
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	provider := cfg.DNSProvider
	if provider == nil {
		if cfg.Backend == nil {
			return nil, errors.New("acme: neither Backend nor DNSProvider is configured")
		}
		provider = &ChallengeDNSProvider{Backend: cfg.Backend}
	}
	if err := os.MkdirAll(cfg.HomeTLSDir, 0o750); err != nil {
		return nil, fmt.Errorf("create HOME_TLS_DIR: %w", err)
	}
	if err := os.MkdirAll(cfg.StorageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ACME storage dir: %w", err)
	}

	var roots *x509.CertPool
	if cfg.CARootFile != "" {
		raw, err := os.ReadFile(cfg.CARootFile)
		if err != nil {
			return nil, fmt.Errorf("read ACME_CA_ROOT %s: %w", cfg.CARootFile, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("ACME_CA_ROOT %s contains no valid PEM certificates", cfg.CARootFile)
		}
	}

	sl := cfg.Logger
	if sl == nil {
		sl = slog.Default()
	}
	zlog := zap.NewNop()
	m := &HomeCertManager{
		cfg:     cfg,
		host:    host,
		storage: &certmagic.FileStorage{Path: cfg.StorageDir},
		solver: dns01GateSolver{
			inner: &certmagic.DNS01Solver{
				DNSManager: certmagic.DNSManager{
					DNSProvider:        provider,
					TTL:                60 * time.Second,
					PropagationDelay:   cfg.PropagationDelay,
					PropagationTimeout: cfg.PropagationTimeout,
					Resolvers:          cfg.Resolvers,
					Logger:             zlog,
				},
			},
		},
		roots:      roots,
		zapLogger:  zlog,
		slog:       sl,
		failoverCh: make(chan struct{}, 1),
	}

	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: m.getConfigForCert,
		Logger:           zlog,
	})
	m.primaryCfg, m.primaryIss = m.newManagedConfig(cfg.PrimaryCA, false)
	if cfg.FallbackCA != "" {
		m.fallbackCfg, m.fallbackIss = m.newManagedConfig(cfg.FallbackCA, cfg.Backend != nil)
	}
	if pair, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.HomeTLSDir, cfg.FileBase+".crt"),
		filepath.Join(cfg.HomeTLSDir, cfg.FileBase+".key"),
	); err == nil {
		p := pair
		m.currentCert = &p
	}
	return m, nil
}

// Host returns the managed certificate hostname (e.g. home.<zone> or *.gate.<domain>).
func (m *HomeCertManager) Host() string { return m.host }

// Status returns nil once a valid certificate is loaded, or a non-sensitive
// HomeCertStatus describing why the initial certificate is not ready yet.
func (m *HomeCertManager) Status() *HomeCertStatus {
	if _, err := m.GetCertificate(nil); err == nil {
		return nil
	}
	m.statusMu.RLock()
	st := m.waitState
	retryAt := m.waitRetryAt
	m.statusMu.RUnlock()
	if st == "" {
		st = "issuing"
	}
	out := &HomeCertStatus{State: st}
	if !retryAt.IsZero() {
		if rem := time.Until(retryAt); rem > 0 {
			out.RetryAfterSec = int((rem + time.Second - 1) / time.Second)
		}
	}
	return out
}

func (m *HomeCertManager) setWaitStatus(state string, retryAt time.Time) {
	m.statusMu.Lock()
	m.waitState = state
	m.waitRetryAt = retryAt
	m.statusMu.Unlock()
}

func (m *HomeCertManager) clearWaitStatus() {
	m.statusMu.Lock()
	m.waitState = ""
	m.waitRetryAt = time.Time{}
	m.statusMu.Unlock()
}

func (m *HomeCertManager) precheckDNS(ctx context.Context) error {
	if m.cfg.DNSProvider != nil || m.cfg.Backend == nil {
		return nil
	}
	pb, ok := m.cfg.Backend.(PrecheckBackend)
	if !ok {
		return nil
	}
	challengeHost := strings.TrimPrefix(m.host, "*.")
	if err := pb.CheckTXT(ctx, "_acme-challenge."+challengeHost); err != nil {
		return precheckRefusalError{err: err}
	}
	return nil
}

// GetCertificate returns the currently active TLS certificate for home.<zone>,
// updated in memory whenever HomeCertManager issues or renews a certificate.
func (m *HomeCertManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.certMu.RLock()
	cert := m.currentCert
	m.certMu.RUnlock()
	if cert != nil {
		return cert, nil
	}
	pair, err := tls.LoadX509KeyPair(
		filepath.Join(m.cfg.HomeTLSDir, m.cfg.FileBase+".crt"),
		filepath.Join(m.cfg.HomeTLSDir, m.cfg.FileBase+".key"),
	)
	if err != nil {
		return nil, fmt.Errorf("home TLS certificate not ready yet: %w", err)
	}
	p := pair
	m.certMu.Lock()
	if m.currentCert == nil {
		m.currentCert = &p
	}
	cert = m.currentCert
	m.certMu.Unlock()
	return cert, nil
}

// Close stops the certificate cache. Safe to call more than once, and after Run.
func (m *HomeCertManager) Close() {
	m.stopOnce.Do(func() {
		if m.cache != nil {
			m.cache.Stop()
		}
	})
}

func (m *HomeCertManager) newManagedConfig(caURL string, withEAB bool) (*certmagic.Config, *certmagic.ACMEIssuer) {
	var cfg *certmagic.Config
	onEvent := func(ctx context.Context, event string, data map[string]any) error {
		switch event {
		case "cert_obtained":
			certPath, _ := data["certificate_path"].(string)
			keyPath, _ := data["private_key_path"].(string)
			if certPath != "" && keyPath != "" {
				if err := m.exportFromStorageKeys(ctx, certPath, keyPath); err != nil {
					m.slog.Warn("acme: export home certificate failed", "event", event, "host", m.host, "err", err)
				}
			}
		case "cert_failed":
			renewal, _ := data["renewal"].(bool)
			errVal, _ := data["error"].(error)
			if renewal && caURL == m.cfg.PrimaryCA && m.fallbackCfg != nil && shouldFailoverACME(errVal) {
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
		Logger:    m.zapLogger,
	})

	tmpl := certmagic.ACMEIssuer{
		CA:                      caURL,
		Email:                   m.cfg.Email,
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		DNS01Solver:             m.solver,
		TrustedRoots:            m.roots,
		Logger:                  m.zapLogger,
	}
	if withEAB {
		backend := m.cfg.Backend
		tmpl.NewAccountFunc = func(ctx context.Context, iss *certmagic.ACMEIssuer, acct acme.Account) (acme.Account, error) {
			pair, err := backend.MintEAB(ctx)
			if err != nil {
				return acct, err
			}
			if pair == nil {
				return acct, errors.New("fallback ACME EAB response is empty")
			}
			iss.ExternalAccount = &acme.EAB{
				KeyID:  pair.KID,
				MACKey: pair.HMACB64URL,
			}
			if len(acct.Contact) == 0 {
				acct.Contact = fallbackContact(pair.Contact)
			}
			return acct, nil
		}
	}
	iss := certmagic.NewACMEIssuer(cfg, tmpl)
	cfg.Issuers = []certmagic.Issuer{iss}
	return cfg, iss
}

type nonInteractiveACMEIssuer struct {
	*certmagic.ACMEIssuer
}

func (n nonInteractiveACMEIssuer) PreCheck(ctx context.Context, names []string, _ bool) error {
	return n.ACMEIssuer.PreCheck(ctx, names, false)
}

// hasStoredACMEAccount reports whether CertMagic storage already holds a
// registration (.json) and private key (.key) under acme/<issuerKey>/users.
// When present (all renewals), CertMagic's setEmail finds gotRecentEmail=true
// and never prompts os.Stdin even when ACME_EMAIL is empty.
func hasStoredACMEAccount(ctx context.Context, storage certmagic.Storage, issuerKey string) bool {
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
// attaches ARI "replaces" on synchronous renewals (EnsureOnce / ForceRenew).
// Only initial issuance with an empty email and no stored account uses
// nonInteractiveACMEIssuer (where there is no prior certificate to replace).
func syncIssuer(ctx context.Context, storage certmagic.Storage, iss *certmagic.ACMEIssuer) certmagic.Issuer {
	if strings.TrimSpace(iss.Email) != "" || hasStoredACMEAccount(ctx, storage, iss.IssuerKey()) {
		return iss
	}
	return nonInteractiveACMEIssuer{iss}
}

func (m *HomeCertManager) newSyncConfig(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) *certmagic.Config {
	onEvent := func(ctx context.Context, event string, data map[string]any) error {
		if event != "cert_obtained" {
			return nil
		}
		return cfg.OnEvent(ctx, event, data)
	}
	return certmagic.New(m.cache, certmagic.Config{
		Storage:   m.storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnEvent:   onEvent,
		Logger:    m.zapLogger,
		Issuers:   []certmagic.Issuer{syncIssuer(ctx, m.storage, iss)},
	})
}

func (m *HomeCertManager) obtainOrRenewSync(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer, force bool) error {
	syncCfg := m.newSyncConfig(ctx, cfg, iss)
	if m.storageHasPair(ctx, iss.IssuerKey()) {
		return syncCfg.RenewCertSync(ctx, m.host, force)
	}
	return syncCfg.ObtainCertSync(ctx, m.host)
}

func (m *HomeCertManager) evictCachedCert(issuerKey string) {
	if m.cache == nil || issuerKey == "" {
		return
	}
	m.cache.RemoveManaged([]certmagic.SubjectIssuer{{
		Subject:   m.host,
		IssuerKey: issuerKey,
	}})
}

func (m *HomeCertManager) getConfigForCert(cert certmagic.Certificate) (*certmagic.Config, error) {
	ctx := context.Background()
	if m.fallbackCfg != nil && m.fallbackIss != nil {
		if m.storageHasPair(ctx, m.fallbackIss.IssuerKey()) && !m.storageHasPair(ctx, m.primaryIss.IssuerKey()) {
			return m.fallbackCfg, nil
		}
	}
	return m.primaryCfg, nil
}

func (m *HomeCertManager) storageHasPair(ctx context.Context, issuerKey string) bool {
	return m.storage.Exists(ctx, certmagic.StorageKeys.SiteCert(issuerKey, m.host)) &&
		m.storage.Exists(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, m.host))
}

func (m *HomeCertManager) exportFromStorageKeys(ctx context.Context, certKey, privKey string) error {
	certPEM, err := m.storage.Load(ctx, certKey)
	if err != nil {
		return err
	}
	keyPEM, err := m.storage.Load(ctx, privKey)
	if err != nil {
		return err
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	keyPath := filepath.Join(m.cfg.HomeTLSDir, m.cfg.FileBase+".key")
	modeOK := false
	if fi, serr := os.Lstat(keyPath); serr == nil && fi.Mode().IsRegular() && fi.Mode().Perm() == m.cfg.KeyMode {
		modeOK = true
	}
	if modeOK && bytes.Equal(certPEM, m.lastCertPEM) && bytes.Equal(keyPEM, m.lastKeyPEM) && VerifyTLSFiles(m.cfg.HomeTLSDir, m.cfg.FileBase) == nil {
		return nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse renewed keypair: %w", err)
	}
	if err := writeTLSFilesAtomicWithMode(m.cfg.HomeTLSDir, m.cfg.FileBase, certPEM, keyPEM, m.cfg.KeyMode); err != nil {
		return err
	}
	m.certMu.Lock()
	p := pair
	m.currentCert = &p
	m.certMu.Unlock()
	m.clearWaitStatus()
	m.lastCertPEM = certPEM
	m.lastKeyPEM = keyPEM
	return nil
}

func (m *HomeCertManager) syncStoredCert(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) (bool, error) {
	if cfg == nil || iss == nil {
		return false, nil
	}
	certKey := certmagic.StorageKeys.SiteCert(iss.IssuerKey(), m.host)
	privKey := certmagic.StorageKeys.SitePrivateKey(iss.IssuerKey(), m.host)
	if !m.storage.Exists(ctx, certKey) || !m.storage.Exists(ctx, privKey) {
		return false, fs.ErrNotExist
	}
	cert, err := cfg.CacheManagedCertificate(ctx, m.host)
	if err != nil {
		return false, err
	}
	if err := m.exportFromStorageKeys(ctx, certKey, privKey); err != nil {
		return false, err
	}
	return cert.NeedsRenewal(cfg), nil
}

func (m *HomeCertManager) isRenewOnlyWake() bool {
	if m.cfg.IsRenewOnly == nil {
		return false
	}
	return m.cfg.IsRenewOnly()
}

func (m *HomeCertManager) EnsureOnce(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	renewOnly := m.isRenewOnlyWake()
	if !renewOnly {
		m.renewWakeIssued = false
	} else {
		if certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour) {
			return nil
		}
		if m.renewWakeIssued {
			return errors.New("acme: renewal wake certificate issuance cap (1 per wake) reached")
		}
	}

	primaryNeedsRenew, err := m.syncStoredCert(ctx, m.primaryCfg, m.primaryIss)
	if err == nil && (!primaryNeedsRenew || (renewOnly && certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour))) {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) && m.fallbackCfg != nil {
		fbNeedsRenew, fbErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
		if fbErr == nil && (!fbNeedsRenew || (renewOnly && certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour))) {
			return nil
		}
	}

	if err := m.precheckDNS(ctx); err != nil {
		return err
	}

	if renewOnly {
		m.renewWakeIssued = true
	}

	err = m.obtainOrRenewSync(ctx, m.primaryCfg, m.primaryIss, false)
	if err == nil {
		_, syncErr := m.syncStoredCert(ctx, m.primaryCfg, m.primaryIss)
		return syncErr
	}
	if m.fallbackCfg == nil || !shouldFailoverACME(err) {
		return err
	}

	m.slog.Warn("acme: primary CA failed; failing over to fallback CA", "host", m.host, "err", err)
	fbErr := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, false)
	if fbErr != nil {
		return fmt.Errorf("primary failed (%w); fallback failed: %v", err, fbErr)
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	_, syncErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
	return syncErr
}

// ForceRenew forces an immediate renewal of home.<zone>, falling back to the
// secondary ACME CA when appropriate, and exports the new certificate.
func (m *HomeCertManager) ForceRenew(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	if m.fallbackCfg != nil && m.fallbackIss != nil {
		if m.storageHasPair(ctx, m.fallbackIss.IssuerKey()) && !m.storageHasPair(ctx, m.primaryIss.IssuerKey()) {
			if err := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, true); err != nil {
				return err
			}
			_, syncErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
			return syncErr
		}
	}

	err := m.obtainOrRenewSync(ctx, m.primaryCfg, m.primaryIss, true)
	if err == nil {
		_, syncErr := m.syncStoredCert(ctx, m.primaryCfg, m.primaryIss)
		return syncErr
	}
	if m.fallbackCfg == nil || !shouldFailoverACME(err) {
		return err
	}

	m.slog.Warn("acme: primary forced renewal failed; failing over to fallback CA", "host", m.host, "err", err)
	if fbErr := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, true); fbErr != nil {
		return fmt.Errorf("primary failed (%w); fallback failed: %v", err, fbErr)
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	_, syncErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
	return syncErr
}

// Run maintains home.<zone>'s certificate until ctx is canceled.
func (m *HomeCertManager) Run(ctx context.Context) {
	defer m.Close()

	delay := 2 * time.Second
	for {
		if err := m.EnsureOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			wait, state, fixed := retryDelayForAttempt(err, delay, now)
			m.setWaitStatus(state, now.Add(wait))
			switch {
			case isDuplicateCertRateLimitErr(err):
				m.slog.Error("acme: duplicate-certificate rate limit reached; skipping fallback CA", "host", m.host, "retry_in", wait, "err", err)
			case state == "capacity_wait":
				m.slog.Warn("acme: challenge-dns capacity limit reached; deferring ACME order", "host", m.host, "retry_in", wait, "err", err)
			case isTooManyFailedAuthErr(err):
				m.slog.Error("acme: CA failed-authorizations rate limit reached; backing off", "host", m.host, "retry_in", wait, "err", err)
			default:
				m.slog.Warn("acme: managing certificate failed; retrying", "host", m.host, "retry_in", wait, "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if !fixed {
				delay *= 2
				if delay > 5*time.Minute {
					delay = 5 * time.Minute
				}
			}
			continue
		}
		m.clearWaitStatus()
		break
	}

	m.slog.Info("acme: certificate active", "host", m.host, "dir", m.cfg.HomeTLSDir)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.failoverCh:
			m.handleFailover(ctx)
		}
	}
}

func (m *HomeCertManager) handleFailover(ctx context.Context) {
	if m.fallbackCfg == nil {
		return
	}
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	renewOnly := m.isRenewOnlyWake()
	if !renewOnly {
		m.renewWakeIssued = false
	} else {
		if certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour) {
			m.slog.Info("acme: skipping fallback renewal during renew-only wake (on-disk cert still valid)", "host", m.host)
			return
		}
		if m.renewWakeIssued {
			m.slog.Info("acme: skipping fallback renewal: renewal wake issuance cap (1 per wake) reached", "host", m.host)
			return
		}
	}
	if fbNeedsRenew, fbErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss); fbErr == nil && (!fbNeedsRenew || (renewOnly && certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour))) {
		m.evictCachedCert(m.primaryIss.IssuerKey())
		return
	}
	if renewOnly {
		m.renewWakeIssued = true
	}
	m.slog.Warn("acme: primary renewal failed; failing over to fallback CA", "host", m.host)
	if err := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, false); err != nil {
		m.slog.Error("acme: fallback renewal failed", "host", m.host, "err", err)
		return
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	if _, err := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.slog.Error("acme: sync fallback certificate failed", "host", m.host, "err", err)
	}
}
