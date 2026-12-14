package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/releasesig"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	DefaultReleaseBase = "https://github.com/galderwood/hogman/releases"
	maxLatestTagBytes  = 16 << 10  // 16 KiB
	maxSHA256SUMSBytes = 64 << 10  // 64 KiB
	maxBinaryBytes     = 256 << 20 // 256 MiB

	defaultDownloadMaxAttempts      = 3
	defaultLowSpeedWindow           = 6 * time.Second
	defaultLowSpeedLimitBytesPerSec = 64 << 10 // 64 KiB/s
	defaultFinalAttemptStallTimeout = 30 * time.Second
)

var (
	releaseVersionRE    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]*$`)
	wingetPackageIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$`)
	VersionQueryTimeout = 5 * time.Second
)

func EffectiveReleaseBase() (baseURL, host string, err error) {
	raw := strings.TrimSpace(os.Getenv("HOGMAN_RELEASE_BASE"))
	if raw == "" {
		raw = DefaultReleaseBase
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", "", clierr.Errorf("invalid release base URL %q (must be https:// without credentials)", raw)
	}
	return u.String(), strings.ToLower(u.Host), nil
}

func ValidateReleaseVersion(raw string) (ver, tag string, err error) {
	v := strings.TrimSpace(strings.TrimRight(raw, "\r\n"))
	v = strings.TrimPrefix(v, "v")
	if v == "" || !releaseVersionRE.MatchString(v) || strings.Contains(v, "..") {
		return "", "", clierr.Errorf("unexpected release version %q", raw)
	}
	return v, "v" + v, nil
}

func AllowedRedirectHost(expectedHost, gotHost string) bool {
	if strings.EqualFold(gotHost, expectedHost) {
		return true
	}
	if strings.EqualFold(expectedHost, "github.com") {
		return strings.EqualFold(gotHost, "objects.githubusercontent.com") ||
			strings.EqualFold(gotHost, "release-assets.githubusercontent.com")
	}
	return false
}

func PlatformBinaryName(goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "darwin/arm64":
		return "hogman-Darwin-arm64", nil
	case "darwin/amd64":
		return "hogman-Darwin-x86_64", nil
	case "linux/amd64":
		return "hogman-Linux-x86_64", nil
	case "linux/arm64":
		return "hogman-Linux-aarch64", nil
	case "windows/amd64":
		return "hogman-windows-amd64.exe", nil
	case "windows/arm64":
		return "hogman-windows-arm64.exe", nil
	default:
		return "", clierr.Errorf("automatic updates are not built for %s/%s", goos, goarch)
	}
}

func ParseSourceURL(raw string) (baseURL, host string, err error) {
	raw = link.TrimMatchingQuotes(raw)
	if raw == "" {
		return "", "", clierr.Errorf("empty update source")
	}
	if parsed, err := link.Parse(raw); err == nil {
		return "https://" + parsed.Host, parsed.Host, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", clierr.Errorf("not a valid server address or link: %v", err)
	}
	if u.User != nil {
		return "", "", clierr.Errorf("the server address must not contain credentials")
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", "", clierr.Errorf("the server address must use https:// (got %q)", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", clierr.Errorf("expected https://<host> or a full /join link, got %q", raw)
	}
	host = strings.ToLower(u.Host)
	return "https://" + host, host, nil
}

func ParseSHA256SUMS(data []byte, wantFile string) (string, error) {
	var found string
	sawLegacyName := false
	lines := strings.Split(string(data), "\n")
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) < 66 {
			continue
		}
		digest := line[:64]
		sep := line[64:66]
		if sep != "  " && sep != " *" {
			continue
		}
		name := line[66:]
		if filepath.Base(name) != name || name == "." || name == ".." {
			continue
		}
		b, err := hex.DecodeString(digest)
		if err != nil || len(b) != sha256.Size {
			continue
		}
		if strings.HasPrefix(name, "hogman-join-") {
			sawLegacyName = true
		}
		if name == wantFile {
			if found != "" {
				return "", clierr.Errorf("SHA256SUMS lists %s more than once", wantFile)
			}
			found = strings.ToLower(hex.EncodeToString(b))
		}
	}
	if found == "" {
		if sawLegacyName && strings.HasPrefix(wantFile, "hogman-") {
			return "", clierr.Errorf("this pen's server is on an older release (SHA256SUMS lists hogman-join-* instead of %s).\n"+
				"  Run 'hogman update' (without --pen) to update from GitHub Releases.", wantFile)
		}
		return "", clierr.Errorf("SHA256SUMS has no checksum entry for %s", wantFile)
	}
	return found, nil
}

func HTTPClient(caFile, caPEM, expectedHost string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		c, err := penapi.ControlClient(caFile)
		if err != nil {
			return nil, err
		}
		tr = c.Transport.(*http.Transport)
	} else if caPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, clierr.Errorf("saved control CA certificate is unreadable")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") || !AllowedRedirectHost(expectedHost, req.URL.Host) {
				return fmt.Errorf("refusing redirect to %s", req.URL.Redacted())
			}
			return nil
		},
	}, nil
}

func FetchLatestReleaseTag(client *http.Client, releaseBase string) (ver, tag, dlBase string, err error) {
	urlStr := strings.TrimRight(releaseBase, "/") + "/latest/download/latest"
	resp, err := client.Get(urlStr)
	if err != nil {
		return "", "", "", clierr.Errorf("cannot reach GitHub Releases at %s: %v\n"+
			"  To update from a pen's server instead: hogman update --pen <zone> or hogman update 'https://<pen-host>'", urlStr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", clierr.Errorf("GitHub Releases returned HTTP %d for %s\n"+
			"  To update from a pen's server instead: hogman update --pen <zone> or hogman update 'https://<pen-host>'", resp.StatusCode, urlStr)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxLatestTagBytes+1))
	if err != nil {
		return "", "", "", clierr.Errorf("failed reading latest release version: %v", err)
	}
	if len(data) > maxLatestTagBytes {
		return "", "", "", clierr.Errorf("latest release pointer exceeds size limit")
	}
	ver, tag, err = ValidateReleaseVersion(string(data))
	if err != nil {
		return "", "", "", err
	}
	return ver, tag, strings.TrimRight(releaseBase, "/") + "/download/" + tag, nil
}

func fetchBoundedReleaseFile(client *http.Client, urlStr, label string, maxBytes int64) ([]byte, error) {
	resp, err := client.Get(urlStr)
	if err != nil {
		return nil, clierr.Errorf("cannot reach %s: %v", urlStr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && strings.HasSuffix(label, "signature") {
		return nil, clierr.Errorf("release manifest %s missing (%s returned HTTP 404); refusing unsigned update", label, urlStr)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, clierr.Errorf("server returned HTTP %d for %s", resp.StatusCode, urlStr)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, clierr.Errorf("failed reading %s: %v", label, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, clierr.Errorf("%s exceeds %d-byte size limit", label, maxBytes)
	}
	return data, nil
}

// VerifiedManifest holds the verified binary digest and signed anti-rollback
// metadata extracted from a dual-signed SHA256SUMS manifest.
type VerifiedManifest struct {
	Digest  string
	Version string
	Serial  uint64
}

// FetchVerifiedManifestURL downloads a SHA256SUMS manifest together with its
// companion Ed25519 (.sig) and ML-DSA-87 (.mldsa87.sig) signatures, enforces
// strict AND verification against the supplied keyrings and context, requires
// signed `# hogman-release-version:` and `# hogman-release-serial:` metadata
// headers, and parses the requested binary's SHA-256 digest.
func FetchVerifiedManifestURL(client *http.Client, urlStr, binName string, edKeys []ed25519.PublicKey, pqKeys []*mldsa.PublicKey, sigCtx string) (VerifiedManifest, error) {
	if strings.ContainsAny(urlStr, "?#") {
		return VerifiedManifest{}, clierr.Errorf("refusing SHA256SUMS URL with query or fragment: %q", urlStr)
	}
	data, err := fetchBoundedReleaseFile(client, urlStr, "SHA256SUMS", maxSHA256SUMSBytes)
	if err != nil {
		return VerifiedManifest{}, err
	}
	edSig, err := fetchBoundedReleaseFile(client, urlStr+".sig", "Ed25519 signature", releasesig.MaxEd25519SigBytes)
	if err != nil {
		return VerifiedManifest{}, err
	}
	pqEnv, err := fetchBoundedReleaseFile(client, urlStr+".mldsa87.sig", "ML-DSA-87 signature", releasesig.MaxMLDSA87SigEnvelopeBytes)
	if err != nil {
		return VerifiedManifest{}, err
	}
	if err := releasesig.VerifyDualManifestSignature(data, edSig, pqEnv, edKeys, pqKeys, sigCtx); err != nil {
		return VerifiedManifest{}, clierr.Errorf("release manifest signature verification failed: %v (refusing update)", err)
	}
	meta, err := releasesig.ParseManifestMetadata(data)
	if err != nil {
		return VerifiedManifest{}, clierr.Errorf("release manifest anti-rollback metadata invalid: %v (refusing update)", err)
	}
	digest, err := ParseSHA256SUMS(data, binName)
	if err != nil {
		return VerifiedManifest{}, err
	}
	return VerifiedManifest{
		Digest:  digest,
		Version: meta.Version,
		Serial:  meta.Serial,
	}, nil
}

// FetchExpectedManifestURL downloads and cryptographically verifies SHA256SUMS
// against the compiled-in pinned dual Ed25519 + ML-DSA-87 release keyrings and
// parses its signed release version, serial, and expected binary SHA-256 digest.
func FetchExpectedManifestURL(client *http.Client, urlStr, binName string) (VerifiedManifest, error) {
	edKeys, pqKeys, err := ActiveReleaseKeyrings()
	if err != nil {
		return VerifiedManifest{}, clierr.Errorf("pinned release keyrings unavailable: %v", err)
	}
	return FetchVerifiedManifestURL(client, urlStr, binName, edKeys, pqKeys, ReleaseSigContext)
}

// FetchVerifiedSHA256URL verifies the manifest and returns only the binary digest.
func FetchVerifiedSHA256URL(client *http.Client, urlStr, binName string, edKeys []ed25519.PublicKey, pqKeys []*mldsa.PublicKey, sigCtx string) (string, error) {
	m, err := FetchVerifiedManifestURL(client, urlStr, binName, edKeys, pqKeys, sigCtx)
	if err != nil {
		return "", err
	}
	return m.Digest, nil
}

// FetchExpectedSHA256URL verifies the manifest against pinned release keys and
// returns only the binary digest.
func FetchExpectedSHA256URL(client *http.Client, urlStr, binName string) (string, error) {
	m, err := FetchExpectedManifestURL(client, urlStr, binName)
	if err != nil {
		return "", err
	}
	return m.Digest, nil
}

func DigestEqualHex(a, b string) bool {
	ab, errA := hex.DecodeString(a)
	bb, errB := hex.DecodeString(b)
	return errA == nil && errB == nil && len(ab) == sha256.Size && len(bb) == sha256.Size && subtle.ConstantTimeCompare(ab, bb) == 1
}

func DownloadVerifiedBinaryURL(client *http.Client, urlStr, binName, wantHex, tmpDir string) (string, error) {
	return DownloadVerifiedBinaryURLWithProgress(client, urlStr, binName, wantHex, tmpDir, nil)
}

type downloadOptions struct {
	MaxAttempts              int
	LowSpeedWindow           time.Duration
	LowSpeedLimitBytesPerSec int64
	FinalAttemptStallTimeout time.Duration
	MaxBytes                 int64
	WatchdogTick             time.Duration
	OnProgress               func(done, total int64)
	OnRetry                  func(nextAttempt, maxAttempts int, reason string)
}

func (o downloadOptions) withDefaults() downloadOptions {
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = defaultDownloadMaxAttempts
	}
	if o.LowSpeedWindow <= 0 {
		o.LowSpeedWindow = defaultLowSpeedWindow
	}
	if o.LowSpeedLimitBytesPerSec <= 0 {
		o.LowSpeedLimitBytesPerSec = defaultLowSpeedLimitBytesPerSec
	}
	if o.FinalAttemptStallTimeout <= 0 {
		o.FinalAttemptStallTimeout = defaultFinalAttemptStallTimeout
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = maxBinaryBytes
	}
	if o.WatchdogTick <= 0 {
		minWindow := o.LowSpeedWindow
		if o.FinalAttemptStallTimeout < minWindow {
			minWindow = o.FinalAttemptStallTimeout
		}
		tick := minWindow / 10
		if tick > 250*time.Millisecond {
			tick = 250 * time.Millisecond
		}
		if tick < 5*time.Millisecond {
			tick = 5 * time.Millisecond
		}
		o.WatchdogTick = tick
	}
	return o
}

type downloadAbortKind int32

const (
	abortNone downloadAbortKind = iota
	abortSlow
	abortStalled
)

type downloadAttemptError struct {
	err       error
	retryable bool
	reason    string
}

type downloadTrackingReader struct {
	r                io.Reader
	total            int64
	read             int64
	lastEmit         time.Time
	attemptStart     time.Time
	bytesRead        *atomic.Int64
	lastProgressNano *atomic.Int64
	onProgress       func(done, total int64)
}

func (p *downloadTrackingReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		p.read += int64(n)
		p.bytesRead.Add(int64(n))
		p.lastProgressNano.Store(int64(time.Since(p.attemptStart)))
	}
	if p.onProgress != nil && p.read > 0 {
		now := time.Now()
		if err == io.EOF || (n > 0 && (p.lastEmit.IsZero() || now.Sub(p.lastEmit) >= 100*time.Millisecond)) {
			p.lastEmit = now
			p.onProgress(p.read, p.total)
		}
	}
	return n, err
}

type diskWriteTracker struct {
	w        io.Writer
	writeErr error
}

func (d *diskWriteTracker) Write(p []byte) (int, error) {
	n, err := d.w.Write(p)
	if err != nil && d.writeErr == nil {
		d.writeErr = err
	}
	return n, err
}

func DownloadVerifiedBinaryURLWithProgress(client *http.Client, urlStr, binName, wantHex, tmpDir string, onProgress func(done, total int64)) (string, error) {
	return downloadVerifiedBinary(client, urlStr, binName, wantHex, tmpDir, downloadOptions{
		OnProgress: onProgress,
	})
}

func downloadVerifiedBinary(client *http.Client, urlStr, binName, wantHex, tmpDir string, opts downloadOptions) (string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	cfg := opts.withDefaults()
	for attempt := 1; attempt <= cfg.MaxAttempts; attempt++ {
		isFinal := attempt == cfg.MaxAttempts
		path, attemptErr := downloadSingleAttempt(client, urlStr, binName, wantHex, tmpDir, attempt, isFinal, cfg)
		if attemptErr.err == nil {
			return path, nil
		}
		if !attemptErr.retryable || isFinal {
			return "", attemptErr.err
		}
		if cfg.OnRetry != nil {
			cfg.OnRetry(attempt+1, cfg.MaxAttempts, attemptErr.reason)
		}
	}
	return "", clierr.Errorf("failed downloading %s", binName)
}

func downloadSingleAttempt(client *http.Client, urlStr, binName, wantHex, tmpDir string, attempt int, isFinal bool, cfg downloadOptions) (string, downloadAttemptError) {
	attemptClient := *client
	if attempt > 1 {
		baseTr, ok := client.Transport.(*http.Transport)
		if !ok && client.Transport == nil {
			baseTr, ok = http.DefaultTransport.(*http.Transport)
		}
		if ok && baseTr != nil {
			// Clone into a fresh transport with keep-alives disabled so the retry
			// dials a new TCP 4-tuple instead of reusing a degraded HTTP/1.1 or
			// HTTP/2 connection while preserving TLSClientConfig (custom CAs).
			clonedTr := baseTr.Clone()
			clonedTr.DisableKeepAlives = true
			attemptClient.Transport = clonedTr
			defer clonedTr.CloseIdleConnections()
		}
	}

	var redirectRejected atomic.Bool
	origCheckRedirect := attemptClient.CheckRedirect
	attemptClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		var err error
		if origCheckRedirect != nil {
			err = origCheckRedirect(req, via)
		} else if len(via) >= 10 {
			err = errors.New("stopped after 10 redirects")
		}
		if err != nil && !errors.Is(err, http.ErrUseLastResponse) {
			redirectRejected.Store(true)
		}
		return err
	}

	closeIdleOnRetry := false
	defer func() {
		if closeIdleOnRetry {
			attemptClient.CloseIdleConnections()
		}
	}()

	attemptCtx, attemptCancel := context.WithCancel(context.Background())
	defer attemptCancel()

	var (
		bytesRead        atomic.Int64
		bodyStartNano    atomic.Int64 // 0 until response headers arrive; offset+1 ns after attemptStart
		lastProgressNano atomic.Int64 // ns offset after attemptStart
		abortKind        atomic.Int32
	)
	attemptStart := time.Now()
	stallTimeout := cfg.LowSpeedWindow
	if isFinal {
		stallTimeout = cfg.FinalAttemptStallTimeout
	}
	checkLowSpeed := !isFinal && cfg.LowSpeedWindow > 0 && cfg.LowSpeedLimitBytesPerSec > 0

	stopWatchdogCh := make(chan struct{})
	watchdogDone := make(chan struct{})
	var stopWatchdogOnce sync.Once
	stopWatchdog := func() {
		stopWatchdogOnce.Do(func() {
			close(stopWatchdogCh)
		})
		<-watchdogDone
	}

	go func() {
		defer close(watchdogDone)
		type byteSample struct {
			at    time.Duration
			bytes int64
		}
		var samples []byteSample
		ticker := time.NewTicker(cfg.WatchdogTick)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatchdogCh:
				return
			case <-attemptCtx.Done():
				return
			case <-ticker.C:
				elapsedNow := time.Since(attemptStart)
				bs := bodyStartNano.Load()
				if bs == 0 {
					if stallTimeout > 0 && elapsedNow >= stallTimeout {
						abortKind.Store(int32(abortStalled))
						attemptCancel()
						return
					}
					continue
				}
				bodyStartOffset := time.Duration(bs - 1)
				if elapsedNow < bodyStartOffset {
					elapsedNow = bodyStartOffset
				}
				lastProgOffset := time.Duration(lastProgressNano.Load())
				if stallTimeout > 0 && elapsedNow-lastProgOffset >= stallTimeout {
					abortKind.Store(int32(abortStalled))
					attemptCancel()
					return
				}
				if checkLowSpeed {
					curBytes := bytesRead.Load()
					if len(samples) == 0 {
						samples = append(samples, byteSample{at: bodyStartOffset, bytes: 0})
					}
					if elapsedNow > samples[len(samples)-1].at {
						samples = append(samples, byteSample{at: elapsedNow, bytes: curBytes})
					}
					if elapsedNow-bodyStartOffset >= cfg.LowSpeedWindow {
						cutoff := elapsedNow - cfg.LowSpeedWindow
						drop := 0
						for drop+1 < len(samples) && samples[drop+1].at <= cutoff {
							drop++
						}
						if drop > 0 {
							copy(samples, samples[drop:])
							samples = samples[:len(samples)-drop]
						}
						windowElapsed := elapsedNow - samples[0].at
						if windowElapsed > 0 {
							delta := curBytes - samples[0].bytes
							rate := float64(delta) / windowElapsed.Seconds()
							if rate < float64(cfg.LowSpeedLimitBytesPerSec) {
								abortKind.Store(int32(abortSlow))
								attemptCancel()
								return
							}
						}
					}
				}
			}
		}
	}()
	defer stopWatchdog()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", downloadAttemptError{
			err:       clierr.Errorf("failed downloading %s: %v", urlStr, err),
			retryable: false,
		}
	}
	resp, err := attemptClient.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if kind := downloadAbortKind(abortKind.Load()); kind != abortNone {
			closeIdleOnRetry = true
			return "", abortedDownloadError(binName, kind, stallTimeout)
		}
		if redirectRejected.Load() || isPermanentRequestError(err) {
			return "", downloadAttemptError{
				err:       clierr.Errorf("failed downloading %s: %v", urlStr, err),
				retryable: false,
			}
		}
		closeIdleOnRetry = true
		return "", downloadAttemptError{
			err:       clierr.Errorf("failed downloading %s: %v", urlStr, err),
			retryable: true,
			reason:    "Connection interrupted",
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode >= 500 && resp.StatusCode <= 599
		if retryable {
			closeIdleOnRetry = true
		}
		return "", downloadAttemptError{
			err:       clierr.Errorf("server returned HTTP %d for %s", resp.StatusCode, urlStr),
			retryable: retryable,
			reason:    fmt.Sprintf("Server returned HTTP %d", resp.StatusCode),
		}
	}
	if resp.ContentLength > cfg.MaxBytes {
		return "", downloadAttemptError{
			err:       sizeLimitError(binName, cfg.MaxBytes),
			retryable: false,
		}
	}

	pattern := "download-*"
	if runtime.GOOS == "windows" || strings.HasSuffix(strings.ToLower(binName), ".exe") {
		pattern = "download-*.exe"
	}
	f, err := os.CreateTemp(tmpDir, pattern)
	if err != nil {
		return "", downloadAttemptError{err: err, retryable: false}
	}
	tmpPath := f.Name()
	keep := false
	defer func() {
		_ = f.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	startOff := int64(time.Since(attemptStart))
	lastProgressNano.Store(startOff)
	bodyStartNano.Store(startOff + 1)

	h := sha256.New()
	var body io.Reader = io.LimitReader(resp.Body, cfg.MaxBytes+1)
	body = &downloadTrackingReader{
		r:                body,
		total:            resp.ContentLength,
		attemptStart:     attemptStart,
		bytesRead:        &bytesRead,
		lastProgressNano: &lastProgressNano,
		onProgress:       cfg.OnProgress,
	}
	dw := &diskWriteTracker{w: f}
	n, err := io.Copy(io.MultiWriter(dw, h), body)
	stopWatchdog()
	if err != nil {
		if dw.writeErr != nil {
			return "", downloadAttemptError{
				err:       clierr.Errorf("failed writing %s: %v", binName, dw.writeErr),
				retryable: false,
			}
		}
		if kind := downloadAbortKind(abortKind.Load()); kind != abortNone {
			closeIdleOnRetry = true
			return "", abortedDownloadError(binName, kind, stallTimeout)
		}
		closeIdleOnRetry = true
		return "", downloadAttemptError{
			err:       clierr.Errorf("failed downloading %s: %v", binName, err),
			retryable: true,
			reason:    "Connection interrupted",
		}
	}
	if n == 0 {
		return "", downloadAttemptError{
			err:       clierr.Errorf("downloaded %s was empty", binName),
			retryable: false,
		}
	}
	if n > cfg.MaxBytes {
		return "", downloadAttemptError{
			err:       sizeLimitError(binName, cfg.MaxBytes),
			retryable: false,
		}
	}
	gotHex := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
	if !DigestEqualHex(gotHex, wantHex) {
		return "", downloadAttemptError{
			err:       clierr.Errorf("downloaded %s failed SHA-256 verification: expected %s, got %s", binName, wantHex, gotHex),
			retryable: false,
		}
	}
	if err := f.Chmod(0o700); err != nil {
		return "", downloadAttemptError{err: err, retryable: false}
	}
	if err := f.Sync(); err != nil {
		return "", downloadAttemptError{err: err, retryable: false}
	}
	if err := f.Close(); err != nil {
		return "", downloadAttemptError{err: err, retryable: false}
	}
	keep = true
	return tmpPath, downloadAttemptError{}
}

func abortedDownloadError(binName string, kind downloadAbortKind, stallTimeout time.Duration) downloadAttemptError {
	if kind == abortSlow {
		return downloadAttemptError{
			err:       clierr.Errorf("download of %s was too slow", binName),
			retryable: true,
			reason:    "Slow connection",
		}
	}
	displayWait := stallTimeout
	if displayWait >= time.Second {
		displayWait = displayWait.Round(time.Second)
	}
	return downloadAttemptError{
		err:       clierr.Errorf("download of %s stalled (no data received for %s)", binName, displayWait),
		retryable: true,
		reason:    "Connection stalled",
	}
}

func sizeLimitError(binName string, maxBytes int64) error {
	if maxBytes >= 1<<20 {
		return clierr.Errorf("downloaded %s exceeds %d MiB size limit", binName, maxBytes>>20)
	}
	return clierr.Errorf("downloaded %s exceeds %d-byte size limit", binName, maxBytes)
}

func isPermanentRequestError(err error) bool {
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var sysRootsErr x509.SystemRootsError
	var tlsRecordErr tls.RecordHeaderError
	return errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &tlsRecordErr)
}

func StageAndVerify(srcPath, dstPath, wantHex string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dstDir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dstDir, ".hogman-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), src)
	if err != nil {
		return err
	}
	if n == 0 {
		return clierr.Errorf("refusing to install empty binary at %s", dstPath)
	}
	gotHex := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
	if !DigestEqualHex(gotHex, wantHex) {
		return clierr.Errorf("staged binary for %s failed SHA-256 check (%s != %s)", dstPath, gotHex, wantHex)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := fsutil.ReplaceExecutable(tmpPath, dstPath); err != nil {
		return err
	}
	keep = true
	return nil
}

func CheckDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".hogman-perm-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func wingetPackageIDFromPath(slashPath string) string {
	segs := strings.Split(slashPath, "/")
	for i := 0; i+4 < len(segs); i++ {
		if strings.EqualFold(segs[i], "microsoft") &&
			strings.EqualFold(segs[i+1], "winget") &&
			strings.EqualFold(segs[i+2], "packages") {
			id, _, _ := strings.Cut(segs[i+3], "_")
			if wingetPackageIDRe.MatchString(id) {
				return id
			}
			return ""
		}
	}
	return ""
}

// DetectPackageManager reports whether exePath appears to be installed and
// managed by a system or user package manager (Homebrew, Scoop, WinGet, or OS
// packages under /usr/bin) so `update` refuses to overwrite it in place.
func DetectPackageManager(exePath, goos string) (name, upgradeCmd string, ok bool) {
	p := filepath.ToSlash(strings.ReplaceAll(exePath, "\\", "/"))
	lp := strings.ToLower(p)
	if goos == "darwin" || goos == "linux" {
		if strings.HasPrefix(p, "/opt/homebrew/Cellar/") ||
			strings.HasPrefix(p, "/usr/local/Cellar/") ||
			strings.Contains(p, "/.linuxbrew/Cellar/") {
			return "Homebrew", "brew upgrade hogman", true
		}
		if p == "/usr/bin/hogman" || p == "/usr/bin/hogman-join" {
			return "your system package manager", "upgrade via your OS package manager", true
		}
	}
	if goos == "windows" {
		if strings.Contains(lp, "/scoop/apps/") {
			return "Scoop", "scoop update hogman", true
		}
		if strings.Contains(lp, "/microsoft/winget/packages/") {
			if id := wingetPackageIDFromPath(p); id != "" {
				return "winget", "winget upgrade --id " + id, true
			}
			return "winget", "winget upgrade hogman", true
		}
	}
	return "", "", false
}

// QueryBinaryVersionLine runs `<bin> --version` with a short timeout and
// returns its output as a sanitized single line (joining any extra lines with
// "; " rather than dropping them).
func QueryBinaryVersionLine(binPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), VersionQueryTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "--version").Output()
	if err != nil {
		return ""
	}
	return link.SingleLine(string(out))
}

// QueryBinaryVersion extracts the version token from `<bin> --version`
// (e.g. "2026.11.24" from "hogman 2026.11.24 darwin/arm64").
func QueryBinaryVersion(binPath string) string {
	fields := strings.Fields(QueryBinaryVersionLine(binPath))
	if len(fields) >= 2 {
		return strings.TrimPrefix(fields[1], "v")
	}
	return ""
}

func parseNumericReleaseVersion(raw string) ([]int, string, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if s == "" {
		return nil, "", false
	}
	suffix := ""
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		suffix = s[i:]
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return nil, "", false
	}
	nums := make([]int, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, "", false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, "", false
		}
		nums[i] = n
	}
	return nums, suffix, true
}

// CompareReleaseVersions compares two dot-separated numeric release versions
// (such as "2026.11.24-d17d2f9" or "0.2.1"). Returns (-1/0/+1, true) when both
// strings parse as numeric release versions and can be ordered unambiguously.
// Same-day different-commit versions return (0, false); callers enforcing
// anti-rollback must rely on signed manifest serials to order them.
func CompareReleaseVersions(a, b string) (int, bool) {
	pa, sufA, okA := parseNumericReleaseVersion(a)
	pb, sufB, okB := parseNumericReleaseVersion(b)
	if !okA || !okB {
		return 0, false
	}
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1, true
		}
		if va > vb {
			return 1, true
		}
	}
	if sufA != sufB {
		return 0, false
	}
	return 0, true
}

// IsSameDayDifferentCommit reports whether a and b have identical numeric
// version prefixes (e.g. same UTC release date) but different commit/build
// suffixes and therefore cannot be ordered without a signed release serial.
func IsSameDayDifferentCommit(a, b string) bool {
	pa, sufA, okA := parseNumericReleaseVersion(a)
	pb, sufB, okB := parseNumericReleaseVersion(b)
	if !okA || !okB || sufA == sufB {
		return false
	}
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va != vb {
			return false
		}
	}
	return true
}

// EnsureCanonicalBinary ensures the single canonical managed binary under
// <configBase>/bin/hogman is up to date atomically, while refusing to let an
// older CLI binary silently downgrade a newer canonical binary shared by other
// pens on this computer. When the canonical binary changes on disk, any
// running hogman-native-host processes for configBase are restarted so open
// browser extensions pick up the new binary immediately.
func EnsureCanonicalBinary(configBase, currentVersion string, note func(string, ...any)) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	dst := state.CanonicalBinaryPath(configBase)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	if fsutil.SameFilePath(self, dst) {
		return dst, nil
	}
	if _, err := os.Stat(dst); err == nil {
		if selfHash, errS := fsutil.FileSHA256(self); errS == nil && selfHash != "" {
			if dstHash, errD := fsutil.FileSHA256(dst); errD == nil && DigestEqualHex(selfHash, dstHash) {
				return dst, nil
			}
		}
		if existingVer := QueryBinaryVersion(dst); existingVer != "" {
			if cmp, ok := CompareReleaseVersions(existingVer, currentVersion); ok && cmp > 0 {
				if note != nil {
					note("keeping newer shared binary %s (%s > %s); run 'hogman update' to update %s", dst, existingVer, currentVersion, self)
				}
				return dst, nil
			}
		}
	}
	if err := fsutil.CopyExecutableAtomic(self, dst); err != nil {
		return "", err
	}
	// On Windows hogman-native-host.exe is a separate copy (not a symlink); keep
	// an existing native-host binary in sync whenever the canonical binary updates.
	if nhBin := nativehost.BinaryPath(configBase); !fsutil.SameFilePath(dst, nhBin) {
		if _, err := os.Lstat(nhBin); err == nil {
			_ = nativehost.InstallBinary(dst, nhBin)
		}
	}
	if n := nativehost.RestartRunning(configBase); n > 0 && note != nil {
		note("restarted browser extension host to use updated hogman")
	}
	return dst, nil
}
