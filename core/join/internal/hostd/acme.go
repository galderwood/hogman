package hostd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/share"
)

// Sentinel errors for per-pen multi-hostname ACME certificate management.
var (
	ErrCertManagerClosed = errors.New("hostd/acme: certificate manager is closed")
	ErrInvalidACMEHost   = errors.New("hostd/acme: invalid hostname for pen zone")
	ErrUnregisteredSNI   = errors.New("hostd/acme: unregistered SNI hostname")
)

// HostCertHandle abstracts a single-hostname ACME certificate manager.
// *share.CertManager satisfies this interface directly; tests may inject a fake.
type HostCertHandle interface {
	Ensure(ctx context.Context) error
	TLSConfig() *tls.Config
	Close()
}

type acmeFailoverRunner interface {
	RunFailoverLoop(ctx context.Context)
}

type shareHostCertHandle struct {
	cm *share.CertManager
}

func (h *shareHostCertHandle) Ensure(ctx context.Context) error {
	return h.cm.EnsureWithBackoff(ctx)
}

func (h *shareHostCertHandle) RunFailoverLoop(ctx context.Context) {
	h.cm.RunFailoverLoop(ctx)
}

func (h *shareHostCertHandle) TLSConfig() *tls.Config {
	return h.cm.TLSConfig()
}

func (h *shareHostCertHandle) Close() {
	h.cm.Close()
}

// MultiACMEConfig configures one pen's per-hostname MultiCertManager.
// StorageDir MUST be that pen's isolated ACME directory (<HostsBase>/<zone>/acme)
// so ACME account keys are reused across hostnames on the same pen and never
// shared across different pens.
type MultiACMEConfig struct {
	Zone               string
	StorageDir         string
	MeshClient         *http.Client
	CAURL              string
	FallbackCAURL      string
	Email              string
	CARootFile         string
	Resolvers          []string
	PropagationDelay   time.Duration
	PropagationTimeout time.Duration
	Logger             *slog.Logger

	// NewHostCertManager overrides per-hostname CertManager creation in tests.
	// When nil, production *share.CertManager instances are created.
	NewHostCertManager func(share.ACMEConfig) (HostCertHandle, error)
}

type hostCertEntry struct {
	handle HostCertHandle
	cancel context.CancelFunc
	done   chan struct{}
}

// MultiCertManager manages strictly per-hostname (non-wildcard) TLS certificates
// for a single connected pen, sharing that pen's isolated StorageDir and ACME
// account key across all registered hostnames on the pen.
type MultiCertManager struct {
	zone       string
	storageDir string
	cfg        MultiACMEConfig
	logger     *slog.Logger
	newHost    func(share.ACMEConfig) (HostCertHandle, error)

	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	mu      sync.RWMutex
	closed  bool
	hosts   map[string]*hostCertEntry
	pending map[string]chan struct{}
	opsWG   sync.WaitGroup
}

// NewMultiCertManager creates a per-pen MultiCertManager backed by cfg.StorageDir.
func NewMultiCertManager(cfg MultiACMEConfig) (*MultiCertManager, error) {
	zone, err := lifecycleNormalizeZone(cfg.Zone)
	if err != nil {
		return nil, err
	}
	storageDir := strings.TrimSpace(cfg.StorageDir)
	if storageDir == "" {
		return nil, errors.New("hostd/acme: storage directory is required")
	}
	cleanStorage := filepath.Clean(storageDir)
	if err := storeCheckNotSymlinkIfExists(cleanStorage, true); err != nil {
		return nil, err
	}
	if cfg.NewHostCertManager == nil && cfg.MeshClient == nil {
		return nil, errors.New("hostd/acme: mesh HTTP client is required")
	}
	if err := os.MkdirAll(cleanStorage, 0o700); err != nil {
		return nil, fmt.Errorf("hostd/acme: create storage dir: %w", err)
	}
	if err := fsutil.RestrictOwnerOnly(cleanStorage); err != nil {
		return nil, fmt.Errorf("hostd/acme: restrict storage dir: %w", err)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = fsutil.DaemonLogger()
	}
	factory := cfg.NewHostCertManager
	if factory == nil {
		factory = func(acmeCfg share.ACMEConfig) (HostCertHandle, error) {
			cm, err := share.NewCertManager(acmeCfg)
			if err != nil {
				return nil, err
			}
			return &shareHostCertHandle{cm: cm}, nil
		}
	}

	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	return &MultiCertManager{
		zone:       zone,
		storageDir: cleanStorage,
		cfg:        cfg,
		logger:     logger,
		newHost:    factory,
		lifeCtx:    lifeCtx,
		lifeCancel: lifeCancel,
		hosts:      make(map[string]*hostCertEntry),
		pending:    make(map[string]chan struct{}),
	}, nil
}

// Zone returns the canonical lowercase pen zone managed by this MultiCertManager.
func (m *MultiCertManager) Zone() string {
	return m.zone
}

// StorageDir returns the pen's isolated ACME storage directory path.
func (m *MultiCertManager) StorageDir() string {
	return m.storageDir
}

func (m *MultiCertManager) hostACMEConfig(normFQDN string) share.ACMEConfig {
	acmeCfg := share.ACMEConfigFromEnv(m.zone, normFQDN, m.storageDir, m.cfg.MeshClient)
	if strings.TrimSpace(m.cfg.CAURL) != "" {
		acmeCfg.PrimaryCA = strings.TrimSpace(m.cfg.CAURL)
		// When an explicit primary CA URL is configured (e.g., staging/test CA),
		// do not implicitly inherit a production fallback CA unless configured.
		acmeCfg.FallbackCA = strings.TrimSpace(m.cfg.FallbackCAURL)
	} else if strings.TrimSpace(m.cfg.FallbackCAURL) != "" {
		acmeCfg.FallbackCA = strings.TrimSpace(m.cfg.FallbackCAURL)
	}
	if strings.TrimSpace(m.cfg.Email) != "" {
		acmeCfg.Email = strings.TrimSpace(m.cfg.Email)
	}
	if strings.TrimSpace(m.cfg.CARootFile) != "" {
		acmeCfg.CARootFile = strings.TrimSpace(m.cfg.CARootFile)
	}
	if len(m.cfg.Resolvers) > 0 {
		acmeCfg.Resolvers = append([]string(nil), m.cfg.Resolvers...)
	}
	if m.cfg.PropagationDelay > 0 {
		acmeCfg.PropagationDelay = m.cfg.PropagationDelay
	}
	if m.cfg.PropagationTimeout > 0 {
		acmeCfg.PropagationTimeout = m.cfg.PropagationTimeout
	}
	acmeCfg.StorageDir = m.storageDir
	acmeCfg.RetryStateDir = filepath.Join(m.storageDir, "retry", certmagic.StorageKeys.Safe(normFQDN))
	acmeCfg.Logger = m.logger
	return acmeCfg
}

// AddHost registers and ensures a strictly per-hostname certificate for fqdn
// under this pen's zone, reusing this pen's isolated StorageDir and ACME account.
// Calling AddHost for an already-registered fqdn is idempotent and returns nil.
func (m *MultiCertManager) AddHost(ctx context.Context, fqdn string) error {
	if m == nil {
		return ErrCertManagerClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	normFQDN, err := lifecycleNormalizeFQDN(fqdn, m.zone)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidACMEHost, err)
	}

	var waitDone chan struct{}
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return ErrCertManagerClosed
		}
		if _, exists := m.hosts[normFQDN]; exists {
			m.mu.Unlock()
			return nil
		}
		if inflight, ok := m.pending[normFQDN]; ok {
			m.mu.Unlock()
			select {
			case <-inflight:
				continue
			case <-ctx.Done():
				return ctx.Err()
			case <-m.lifeCtx.Done():
				return ErrCertManagerClosed
			}
		}
		waitDone = make(chan struct{})
		m.pending[normFQDN] = waitDone
		m.opsWG.Add(1)
		m.mu.Unlock()
		break
	}
	defer func() {
		m.mu.Lock()
		delete(m.pending, normFQDN)
		m.mu.Unlock()
		close(waitDone)
		m.opsWG.Done()
	}()

	handle, err := m.newHost(m.hostACMEConfig(normFQDN))
	if err != nil {
		return err
	}
	if handle == nil {
		return fmt.Errorf("hostd/acme: factory returned nil cert handle for %s", normFQDN)
	}

	ensureCtx, ensureCancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(m.lifeCtx, ensureCancel)
	ensureErr := handle.Ensure(ensureCtx)
	stopAfter()
	ensureCancel()
	if ensureErr != nil {
		handle.Close()
		m.mu.RLock()
		closed := m.closed
		m.mu.RUnlock()
		if closed {
			return ErrCertManagerClosed
		}
		return ensureErr
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		handle.Close()
		return ErrCertManagerClosed
	}
	if _, exists := m.hosts[normFQDN]; exists {
		m.mu.Unlock()
		handle.Close()
		return nil
	}
	hostCtx, cancel := context.WithCancel(m.lifeCtx)
	done := make(chan struct{})
	if runner, ok := handle.(acmeFailoverRunner); ok {
		go func() {
			defer close(done)
			runner.RunFailoverLoop(hostCtx)
		}()
	} else {
		close(done)
	}
	m.hosts[normFQDN] = &hostCertEntry{
		handle: handle,
		cancel: cancel,
		done:   done,
	}
	m.mu.Unlock()
	return nil
}

// RemoveHost stops and removes the per-hostname certificate manager for fqdn.
// When purgeCert is true, cached certificates and private keys for fqdn are
// purged from this pen's ACME storage while preserving the pen's ACME account
// key and all other registered hostnames' certificates.
func (m *MultiCertManager) RemoveHost(fqdn string, purgeCert bool) error {
	if m == nil {
		return nil
	}
	normFQDN, err := lifecycleNormalizeFQDN(fqdn, m.zone)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidACMEHost, err)
	}

	var (
		entry    *hostCertEntry
		waitDone chan struct{}
	)
	for {
		m.mu.Lock()
		if inflight, ok := m.pending[normFQDN]; ok {
			m.mu.Unlock()
			<-inflight
			continue
		}
		if m.closed {
			m.mu.Unlock()
			return ErrCertManagerClosed
		}
		entry = m.hosts[normFQDN]
		delete(m.hosts, normFQDN)
		waitDone = make(chan struct{})
		m.pending[normFQDN] = waitDone
		m.opsWG.Add(1)
		m.mu.Unlock()
		break
	}
	defer func() {
		m.mu.Lock()
		delete(m.pending, normFQDN)
		m.mu.Unlock()
		close(waitDone)
		m.opsWG.Done()
	}()

	if entry != nil {
		entry.cancel()
		<-entry.done
		entry.handle.Close()
	}

	if purgeCert {
		var purgeErr error
		if err := share.PurgeCachedShareCert(m.storageDir, normFQDN); err != nil {
			purgeErr = err
		}
		retryDir := filepath.Join(m.storageDir, "retry", certmagic.StorageKeys.Safe(normFQDN))
		if err := os.RemoveAll(retryDir); err != nil && purgeErr == nil {
			purgeErr = err
		}
		if purgeErr != nil {
			return purgeErr
		}
	}
	return nil
}

// TLSConfig returns a TLS 1.2+ config with session tickets disabled whose
// GetConfigForClient and GetCertificate callbacks dispatch strictly to the
// exact registered hostname matching normalized SNI, failing closed on empty,
// wildcard, cross-zone, or unregistered hostnames on both full and resumed
// handshakes.
func (m *MultiCertManager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
		GetConfigForClient:     m.getConfigForClient,
		GetCertificate:         m.getCertificate,
	}
}

func (m *MultiCertManager) lookupHostEntry(chi *tls.ClientHelloInfo) (string, *hostCertEntry, error) {
	if m == nil {
		return "", nil, ErrCertManagerClosed
	}
	if chi == nil {
		return "", nil, fmt.Errorf("%w: missing ClientHelloInfo", ErrUnregisteredSNI)
	}
	if chi.ServerName == "" {
		return "", nil, fmt.Errorf("%w: empty SNI", ErrUnregisteredSNI)
	}
	strictSNI, err := normalizeStrictHostname(chi.ServerName)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid SNI %q", ErrUnregisteredSNI, chi.ServerName)
	}
	sni, err := lifecycleNormalizeFQDN(strictSNI, m.zone)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrUnregisteredSNI, err)
	}

	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return "", nil, ErrCertManagerClosed
	}
	entry, ok := m.hosts[sni]
	m.mu.RUnlock()
	if !ok || entry == nil || entry.handle == nil {
		return "", nil, fmt.Errorf("%w: %s", ErrUnregisteredSNI, sni)
	}
	return sni, entry, nil
}

func (m *MultiCertManager) getConfigForClient(chi *tls.ClientHelloInfo) (*tls.Config, error) {
	if _, _, err := m.lookupHostEntry(chi); err != nil {
		return nil, err
	}
	// Return a fresh per-handshake *tls.Config so callers mutating the outer
	// TLSConfig (for example re-enabling session tickets) cannot bypass
	// SessionTicketsDisabled or SNI enforcement.
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
		GetCertificate:         m.getCertificate,
	}, nil
}

func (m *MultiCertManager) getCertificate(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sni, entry, err := m.lookupHostEntry(chi)
	if err != nil {
		return nil, err
	}

	hostTLS := entry.handle.TLSConfig()
	if hostTLS == nil || hostTLS.GetCertificate == nil {
		return nil, fmt.Errorf("hostd/acme: host %s has no GetCertificate callback", sni)
	}
	normCHI := *chi
	normCHI.ServerName = sni
	cert, err := hostTLS.GetCertificate(&normCHI)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, fmt.Errorf("hostd/acme: host %s returned nil certificate", sni)
	}
	return cert, nil
}

// Hosts returns a sorted list of currently registered FQDNs on this pen.
func (m *MultiCertManager) Hosts() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.hosts))
	for fqdn := range m.hosts {
		out = append(out, fqdn)
	}
	sort.Strings(out)
	return out
}

// Close stops all per-hostname certificate managers and background failover loops.
func (m *MultiCertManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		m.opsWG.Wait()
		return
	}
	m.closed = true
	m.lifeCancel()
	entries := make([]*hostCertEntry, 0, len(m.hosts))
	for fqdn, entry := range m.hosts {
		entries = append(entries, entry)
		delete(m.hosts, fqdn)
	}
	m.mu.Unlock()

	for _, entry := range entries {
		entry.cancel()
		<-entry.done
		entry.handle.Close()
	}
	m.opsWG.Wait()
}
